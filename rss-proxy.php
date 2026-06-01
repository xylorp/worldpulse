<?php
header('Access-Control-Allow-Origin: *');
header('X-Content-Type-Options: nosniff');

function bail($code, $msg) {
    http_response_code($code);
    header('Content-Type: text/plain; charset=utf-8');
    echo $msg;
    exit;
}

// ── ALLOWLIST ────────────────────────────────────────────────────────────────
$ALLOWED_DOMAINS = [
    'www.c-span.org','www.pbs.org','feeds.npr.org','rsshub.app',
    'feeds.bbci.co.uk','www.theguardian.com','www.thetimes.co.uk',
    'www.france24.com','www.lemonde.fr','www.rfi.fr',
    'rss.dw.com','www.spiegel.de',
    'www.rt.com','tass.com','meduza.io',
    'www.xinhuanet.com','en.people.cn','www.cgtn.com','www.globaltimes.cn',
    'www3.nhk.or.jp','www.japantimes.co.jp','www.asahi.com',
    'ddnews.gov.in','feeds.feedburner.com','www.thehindu.com','timesofindia.indiatimes.com',
    'world.kbs.co.kr','www.koreaherald.com',
    'www.presstv.ir','en.irna.ir',
    'www.aljazeera.com','www.qatar-tribune.com',
    'www.haaretz.com','www.jpost.com',
    'saudigazette.com.sa','www.arabnews.com',
    'www.sabcnews.com','www.dailymaverick.co.za',
    'www.channelstv.com','punchng.com',
    'english.ahram.org.eg','egyptindependent.com',
    'agenciabrasil.ebc.com.br','feeds.folha.uol.com.br',
    'www.eluniversal.com.mx','www.proceso.com.mx',
    'www.abc.net.au','www.theaustralian.com.au',
    'www.trtworld.com','www.hurriyetdailynews.com',
    'www.telesurenglish.net',
    'kcnawatch.org',
];

// ── PARSE & VALIDATE URL ─────────────────────────────────────────────────────
$raw = isset($_GET['url']) ? trim($_GET['url']) : '';
if (empty($raw)) bail(400, 'ERROR: No URL provided');

$parts = parse_url($raw);
if (!$parts || empty($parts['scheme']) || empty($parts['host']))
    bail(400, 'ERROR: Malformed URL');

if (!in_array(strtolower($parts['scheme']), ['http','https'], true))
    bail(400, 'ERROR: Only http/https allowed');

$host = strtolower($parts['host']);
if (!in_array($host, $ALLOWED_DOMAINS, true))
    bail(403, 'ERROR: Domain not in allowlist: ' . $host);

// ── SSRF GUARD ───────────────────────────────────────────────────────────────
$resolved = gethostbyname($host);
if ($resolved === $host)
    bail(502, 'ERROR: Could not resolve host: ' . $host);

if (filter_var($resolved, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false)
    bail(403, 'ERROR: Resolved to private/reserved IP: ' . $resolved);

// ── FETCH VIA CURL ───────────────────────────────────────────────────────────
if (!function_exists('curl_init'))
    bail(500, 'ERROR: cURL is not available on this server. Enable the php-curl extension.');

$ch = curl_init();
curl_setopt_array($ch, [
    CURLOPT_URL            => $raw,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT        => 10,
    CURLOPT_CONNECTTIMEOUT => 5,
    CURLOPT_FOLLOWLOCATION => false,   // no redirects — prevents redirect-based SSRF
    CURLOPT_MAXREDIRS      => 0,
    CURLOPT_SSL_VERIFYPEER => true,
    CURLOPT_SSL_VERIFYHOST => 2,
    CURLOPT_USERAGENT      => 'Mozilla/5.0 (compatible; WorldPulse/1.0; +https://xylorp.com)',
    CURLOPT_HTTPHEADER     => [
        'Accept: application/rss+xml, application/atom+xml, application/xml, text/xml, */*',
        'Accept-Language: en-US,en;q=0.9',
        'Cache-Control: no-cache',
    ],
    CURLOPT_ENCODING       => 'gzip, deflate',
]);

$content  = curl_exec($ch);
$httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
$curlErr  = curl_error($ch);
curl_close($ch);

if ($content === false || $curlErr)
    bail(502, 'ERROR: cURL failed — ' . $curlErr . ' (resolved IP: ' . $resolved . ')');

if ($httpCode >= 400)
    bail(502, 'ERROR: Upstream returned HTTP ' . $httpCode . ' for ' . $raw);

if (empty($content))
    bail(502, 'ERROR: Empty response from ' . $raw);

// ── SNIFF FOR RSS/ATOM ───────────────────────────────────────────────────────
$sniff = substr(ltrim($content), 0, 300);
if (stripos($sniff, '<rss')   === false &&
    stripos($sniff, '<feed')  === false &&
    stripos($sniff, '<?xml')  === false &&
    stripos($sniff, '<rdf')   === false) {
    bail(502, 'ERROR: Response is not RSS/Atom. First 300 chars: ' . $sniff);
}

// ── RETURN FEED ──────────────────────────────────────────────────────────────
header('Content-Type: application/xml; charset=utf-8');
echo $content;