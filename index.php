<?php
declare(strict_types=1);

$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || (isset($_SERVER['SERVER_PORT']) && (int) $_SERVER['SERVER_PORT'] === 443)
    || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https');

if (!headers_sent()) {
    header('X-Frame-Options: SAMEORIGIN');
    header('X-Content-Type-Options: nosniff');
    header('X-XSS-Protection: 1; mode=block');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
    header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; script-src 'self' 'unsafe-inline'; base-uri 'self'; form-action 'self'; frame-ancestors 'self';");
}

if (session_status() === PHP_SESSION_NONE) {
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    @session_start();
}

if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION['csrf_token'];

$siteName        = 'Ede Servis';
$siteTagline     = 'İSTANBUL MOTOSİKLET KURTARICI';
$phoneDisplay    = '0533 370 7943';
$phoneClean      = '905333707943';
$phoneHref       = 'tel:+905333707943';
$whatsappBaseUrl = 'https://wa.me/' . $phoneClean;

$scheme   = $isHttps ? 'https' : 'http';
$rawHost  = (string) ($_SERVER['HTTP_HOST'] ?? '');
$host     = preg_match('/^[a-zA-Z0-9.-]+(?::\d{1,5})?$/', $rawHost) ? $rawHost : 'edeservis.com';
$rawPath  = strtok((string) ($_SERVER['REQUEST_URI'] ?? '/'), '?') ?: '/';
$cleanUri = preg_replace('/[^\w\/.~-]/', '', $rawPath) ?: '/';

$canonicalUrl = $scheme . '://' . $host . $cleanUri;
$baseDir      = rtrim(str_replace('\\', '/', dirname($cleanUri)), '/');
$baseUrl      = $scheme . '://' . $host . ($baseDir === '' ? '' : $baseDir);
$ogImageUrl   = rtrim($baseUrl, '/') . '/images/hero-moto.jpg';

$metaTitle       = 'Ede Servis | İstanbul 7/24 Motosiklet Çekici ve Motor Kurtarıcı — ' . $phoneDisplay;
$metaDescription = 'İstanbul içi 7/24 yalnızca motosiklet çekici ve motor kurtarıcı hizmeti. Tamir değil, sadece bulunduğunuz noktadan istediğiniz adrese veya servise güvenli motosiklet taşıma. Ara: ' . $phoneDisplay;
$metaKeywords    = 'istanbul motosiklet çekici, istanbul motor kurtarıcı, motosiklet taşıma istanbul, 7/24 motor çekici, acil motosiklet kurtarıcı, avrupa yakası motor çekici, anadolu yakası motor çekici, ede servis';

function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function cleanInput(string $value, int $maxLength): string
{
    $stripped = strip_tags($value);
    $singleLine = preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $stripped) ?? '';
    $trimmed = trim($singleLine);
    if (function_exists('mb_substr')) {
        return mb_substr($trimmed, 0, $maxLength, 'UTF-8');
    }
    return substr($trimmed, 0, $maxLength);
}

$allowedMotoTypes = [
    'Scooter / Maxi Scooter',
    'Naked / Street',
    'Racing / Supersport',
    'Enduro / Touring',
    'Chopper / Cruiser',
    'Diğer',
];

$allowedReasons = [
    'Arıza / Motor Çalışmıyor',
    'Lastik Patladı / Zincir Koptu',
    'Kaza Sonrası Kurtarma',
    'Servise / Ekspertize / Adrese Nakil',
];

$formSubmitted  = false;
$formErrors     = [];
$generatedWaUrl = '';
$formData       = [
    'moto_type' => $allowedMotoTypes[0],
    'reason'    => $allowedReasons[0],
    'pickup'    => '',
    'dropoff'   => '',
    'note'      => '',
];

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['action']) && $_POST['action'] === 'quick_dispatch') {
    $honeypot = trim((string) ($_POST['website_check'] ?? ''));
    $postedToken = (string) ($_POST['csrf_token'] ?? '');

    if ($honeypot !== '') {
        $formErrors[] = 'Geçersiz form gönderimi algılandı.';
    } elseif (!hash_equals($csrfToken, $postedToken)) {
        $formErrors[] = 'Güvenlik doğrulaması başarısız oldu. Lütfen sayfayı yenileyip tekrar deneyin.';
    } else {
        $now = time();
        $windowStart = (int) ($_SESSION['rl_window'] ?? $now);
        $hitCount    = (int) ($_SESSION['rl_count'] ?? 0);
        if (($now - $windowStart) > 60) {
            $windowStart = $now;
            $hitCount    = 0;
        }
        $hitCount++;
        $_SESSION['rl_window'] = $windowStart;
        $_SESSION['rl_count']  = $hitCount;

        if ($hitCount > 6) {
            $formErrors[] = 'Çok fazla istek gönderildi. Lütfen kısa bir süre sonra tekrar deneyin veya doğrudan arayın.';
        } else {
            $rawMoto   = cleanInput((string) ($_POST['moto_type'] ?? ''), 60);
            $rawReason = cleanInput((string) ($_POST['reason'] ?? ''), 80);

            $formData['moto_type'] = in_array($rawMoto, $allowedMotoTypes, true) ? $rawMoto : $allowedMotoTypes[0];
            $formData['reason']    = in_array($rawReason, $allowedReasons, true) ? $rawReason : $allowedReasons[0];
            $formData['pickup']    = cleanInput((string) ($_POST['pickup'] ?? ''), 120);
            $formData['dropoff']   = cleanInput((string) ($_POST['dropoff'] ?? ''), 120);
            $formData['note']      = cleanInput((string) ($_POST['note'] ?? ''), 180);

            if ($formData['pickup'] === '') {
                $formErrors[] = 'Lütfen motosikletin alınacağı İstanbul ilçesini ve konumu yazın.';
            }

            if (empty($formErrors)) {
                $formSubmitted = true;
                $lines = [
                    'Merhaba Ede Servis, İstanbul içi motosiklet çekici talebim var:',
                    '• Motor Tipi: ' . $formData['moto_type'],
                    '• Çekim Nedeni: ' . $formData['reason'],
                    '• Alınacak Yer (İstanbul): ' . $formData['pickup'],
                ];
                if ($formData['dropoff'] !== '') {
                    $lines[] = '• Bırakılacak Yer: ' . $formData['dropoff'];
                }
                if ($formData['note'] !== '') {
                    $lines[] = '• Ek Bilgi: ' . $formData['note'];
                }
                $generatedWaUrl = $whatsappBaseUrl . '?text=' . rawurlencode(implode("\n", $lines));
            }
        }
    }
}

$services = [
    [
        'tag'   => 'İSTANBUL İÇİ KURTARMA',
        'title' => 'Yolda Kalan Motoru Çekme',
        'desc'  => 'Çalışmayan, marş basmayan veya seyir halinde duran motosikletinizi İstanbul içinde bulunduğu noktadan alıp istediğiniz servise ya da eve çekiyoruz.',
        'image' => 'images/moto-loading.jpg',
        'alt'   => 'İstanbul içi motosiklet çekici desteği için hazır kurtarıcı aracı',
    ],
    [
        'tag'   => 'ÇİZİKSİZ SABİTLEME',
        'title' => 'Ön Teker Kızağı ile Nakil',
        'desc'  => 'Otomobil çekicisi değil, sadece motosiklete uygun taşıma düzeneği kullanıyoruz. Ön teker çelik kızağa oturur, yumuşak kayışlar grenaja değmeden sabitler.',
        'image' => 'images/moto-straps.jpg',
        'alt'   => 'Ön teker kızağı ve yumuşak kayışlarla sabitlenmiş motosiklet',
    ],
    [
        'tag'   => 'NOKTADAN NOKTAYA',
        'title' => 'Servis, Noter & Ev Transferi',
        'desc'  => 'Alım-satım, ekspertiz, plakasız motor teslimatı veya bakım öncesi-sonrası taşımalarda motosikletinizi bir adresten diğerine güvenle ulaştırıyoruz.',
        'image' => 'images/moto-carrier.jpg',
        'alt'   => 'Taşıma aracında gergi kayışlarıyla dik ve dengeli sabitlenmiş motosiklet',
    ],
];

$situations = [
    [
        'title' => 'Motor Çalışmıyor veya Stop Etti',
        'text'  => 'Akü bitmesi, elektrik kesintisi ya da mekanik arıza durumunda yerinde tamirle vakit kaybetmeden motorunuzu doğrudan belirttiğiniz ustaya veya yetkili servise çekiyoruz.',
    ],
    [
        'title' => 'Lastik Patlaması veya Zincir Kopması',
        'text'  => 'İnik lastikle veya kopmuş zincirle sürüş yapmak janta ve aktarma organlarına zarar verir. Motorunuzu yürütmeden rampadan yükleyip istediğiniz noktaya bırakıyoruz.',
    ],
    [
        'title' => 'Kaza ve Devrilme Sonrası Kurtarma',
        'text'  => 'Darbe almış, gidonu eğilmiş veya yürümeyecek durumdaki motosikletleri bulunduğu yerden ekstra hasar oluşmadan alıp güvenli adrese teslim ediyoruz.',
    ],
    [
        'title' => 'İstanbul İçi Adresten Adrese Çekim',
        'text'  => 'Sadece acil yolda kalmalarda değil; noter devri, ekspertiz randevusu, kapalı garaj çıkışı ve servis gidiş-dönüşlerinde de planlı taşıma yapıyoruz.',
    ],
];

$highlights = [
    [
        'title' => 'Sadece Çekici — Tamir Yok',
        'desc'  => 'Mekanik tamir veya parça değişimi yapmayız; işimiz motosikletinizi bir noktadan diğerine güvenle çekmektir.',
    ],
    [
        'title' => 'Yalnızca İstanbul İçi',
        'desc'  => 'Avrupa ve Anadolu Yakası genelinde tek odağımız İstanbul içi hızlı ulaşım ve zamanında teslimattır.',
    ],
    [
        'title' => 'Her Segment Motosiklet',
        'desc'  => '50cc scooter modellerinden ağır touring, chopper ve supersport motorlara kadar uygun sabitleme.',
    ],
    [
        'title' => 'Önceden Net Ücret',
        'desc'  => 'Alınacak ve bırakılacak ilçe bilgisine göre araç yola çıkmadan önce net çekici ücreti paylaşılır.',
    ],
];

$europeDistricts = [
    'Arnavutköy', 'Avcılar', 'Bağcılar', 'Bahçelievler', 'Bakırköy', 'Başakşehir',
    'Bayrampaşa', 'Beşiktaş', 'Beylikdüzü', 'Beyoğlu', 'Büyükçekmece', 'Çatalca',
    'Esenler', 'Esenyurt', 'Eyüpsultan', 'Fatih', 'Gaziosmanpaşa', 'Güngören',
    'Kağıthane', 'Küçükçekmece', 'Sarıyer', 'Silivri', 'Sultangazi', 'Şişli', 'Zeytinburnu',
];

$anatoliaDistricts = [
    'Adalar (Vapur İskelesi)', 'Ataşehir', 'Beykoz', 'Çekmeköy', 'Kadıköy', 'Kartal',
    'Maltepe', 'Pendik', 'Sancaktepe', 'Sultanbeyli', 'Şile', 'Tuzla', 'Ümraniye', 'Üsküdar',
];

$faqs = [
    [
        'q' => 'Yerinde tamir, lastik yamama veya akü takviye yapıyor musunuz?',
        'a' => 'Hayır. Ede Servis tamir hizmeti vermez; yalnızca motosiklet kurtarıcı ve çekici hizmeti sunar. Motosikletinizi bulunduğu yerden alıp seçtiğiniz servise, ustanıza veya ev adresinize güvenle çekeriz.',
    ],
    [
        'q' => 'Hangi şehirlerde hizmet veriyorsunuz?',
        'a' => 'Yalnızca İstanbul içi hizmet veriyoruz. Avrupa Yakası ve Anadolu Yakası’nın tüm ilçelerinden bir diğerine 7/24 motosiklet çekimi yapıyoruz.',
    ],
    [
        'q' => 'Otomobil veya hafif ticari araç çekiyor musunuz?',
        'a' => 'Hayır, sadece motosiklet çekiyoruz. Kullandığımız rampa eğimi, ön teker sabitleme kızağı ve yumuşak bağlantı kayışları yalnızca iki tekerlekli araçların dengeli taşınması içindir.',
    ],
    [
        'q' => 'Taşıma sırasında grenajlara, aynalara veya boyaya zarar gelir mi?',
        'a' => 'Ön teker çelik tekerlek kızağına oturtulur ve ardından alt şasi veya uygun bağlantı noktalarından tekstil soft-loop kayışlarla gerdirilir. Grenaj ve boyalı aksamlara metal kanca temas ettirilmez.',
    ],
    [
        'q' => 'Çekici ücreti nasıl belirleniyor?',
        'a' => 'Ücret; İstanbul içinde motosikletin alınacağı ilçe, bırakılacağı ilçe ve tekerleğin dönüp dönmediği gibi yükleme koşullarına göre hesaplanır. Yola çıkmadan önce net fiyatı telefonda öğrenirsiniz.',
    ],
];

$schemaData = [
    '@context' => 'https://schema.org',
    '@graph' => [
        [
            '@type'       => 'EmergencyService',
            '@id'         => $canonicalUrl . '#business',
            'name'        => $siteName . ' — İstanbul 7/24 Motosiklet Kurtarıcı',
            'description' => $metaDescription,
            'url'         => $canonicalUrl,
            'telephone'   => '+905333707943',
            'image'       => $ogImageUrl,
            'areaServed'  => [
                '@type' => 'City',
                'name'  => 'İstanbul',
            ],
            'openingHoursSpecification' => [
                [
                    '@type'     => 'OpeningHoursSpecification',
                    'dayOfWeek' => ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'],
                    'opens'     => '00:00',
                    'closes'    => '23:59',
                ],
            ],
            'contactPoint' => [
                '@type'             => 'ContactPoint',
                'telephone'         => '+905333707943',
                'contactType'       => 'customer service',
                'areaServed'        => 'TR-34',
                'availableLanguage' => 'Turkish',
            ],
        ],
        [
            '@type'      => 'FAQPage',
            'mainEntity' => array_map(static function (array $item): array {
                return [
                    '@type' => 'Question',
                    'name'  => $item['q'],
                    'acceptedAnswer' => [
                        '@type' => 'Answer',
                        'text'  => $item['a'],
                    ],
                ];
            }, $faqs),
        ],
    ],
];

$defaultWaUrl = $whatsappBaseUrl . '?text=' . rawurlencode('Merhaba Ede Servis, İstanbul içi motosiklet çekici için bilgi almak istiyorum.');
$jsonFlags    = JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES;
?>
<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">

    <title><?= e($metaTitle) ?></title>
    <meta name="description" content="<?= e($metaDescription) ?>">
    <meta name="keywords" content="<?= e($metaKeywords) ?>">
    <meta name="author" content="<?= e($siteName) ?>">
    <meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large, max-video-preview:-1">
    <meta name="geo.region" content="TR-34">
    <meta name="geo.placename" content="İstanbul">
    <meta name="theme-color" content="#121418">
    <link rel="canonical" href="<?= e($canonicalUrl) ?>">

    <meta property="og:type" content="website">
    <meta property="og:locale" content="tr_TR">
    <meta property="og:site_name" content="<?= e($siteName) ?>">
    <meta property="og:title" content="<?= e($metaTitle) ?>">
    <meta property="og:description" content="<?= e($metaDescription) ?>">
    <meta property="og:url" content="<?= e($canonicalUrl) ?>">
    <meta property="og:image" content="<?= e($ogImageUrl) ?>">
    <meta property="og:image:alt" content="Ede Servis İstanbul 7/24 Motosiklet Kurtarıcı">

    <meta name="twitter:card" content="summary_large_image">
    <meta name="twitter:title" content="<?= e($metaTitle) ?>">
    <meta name="twitter:description" content="<?= e($metaDescription) ?>">
    <meta name="twitter:image" content="<?= e($ogImageUrl) ?>">

    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%23121418'/%3E%3Cpath d='M16 18h32v7H24v6h20v7H24v6h24v7H16z' fill='%23E8501A'/%3E%3C/svg%3E">

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@600;700;800&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">

    <script type="application/ld+json"><?= json_encode($schemaData, $jsonFlags | JSON_PRETTY_PRINT) ?></script>

    <style>
        :root {
            --ink-950: #0E1014;
            --ink-900: #14171D;
            --ink-800: #1D212A;
            --ink-700: #2A303C;
            --accent: #E8501A;
            --accent-hover: #C93F10;
            --accent-soft: #FFF1EC;
            --text-dark: #14171D;
            --text-body: #424957;
            --text-muted: #697282;
            --border: #E3E6EC;
            --surface-soft: #F4F5F7;
            --white: #FFFFFF;
            --wa-green: #16A34A;
            --wa-green-hover: #15803D;
            --radius-sm: 6px;
            --radius-md: 10px;
            --radius-lg: 14px;
            --shadow-sm: 0 2px 10px rgba(14, 16, 20, 0.05);
            --shadow-md: 0 12px 30px rgba(14, 16, 20, 0.08);
            --shadow-lg: 0 20px 46px rgba(14, 16, 20, 0.18);
            --container: 1180px;
        }

        *, *::before, *::after {
            box-sizing: border-box;
        }

        html {
            scroll-behavior: smooth;
            scroll-padding-top: 84px;
            overflow-x: clip;
        }

        body {
            margin: 0;
            font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            color: var(--text-body);
            background-color: var(--white);
            line-height: 1.62;
            -webkit-font-smoothing: antialiased;
            overflow-x: clip;
        }

        img {
            max-width: 100%;
            display: block;
        }

        a {
            color: inherit;
            text-decoration: none;
        }

        .container {
            width: 100%;
            max-width: var(--container);
            margin: 0 auto;
            padding: 0 20px;
        }

        .eyebrow {
            display: inline-block;
            font-size: 11.5px;
            font-weight: 700;
            letter-spacing: 0.14em;
            text-transform: uppercase;
            color: var(--accent);
            margin-bottom: 8px;
        }

        .section-heading {
            font-family: 'Outfit', sans-serif;
            font-size: clamp(26px, 3.6vw, 38px);
            font-weight: 800;
            line-height: 1.12;
            letter-spacing: -0.02em;
            color: var(--text-dark);
            margin: 0;
        }

        .topbar {
            background-color: var(--ink-950);
            color: #C7CDD6;
            font-size: 12.5px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.08);
        }

        .topbar-inner {
            display: flex;
            align-items: center;
            justify-content: space-between;
            min-height: 36px;
            gap: 12px;
        }

        .topbar-left {
            display: flex;
            align-items: center;
            gap: 9px;
        }

        .topbar-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background-color: var(--accent);
            flex-shrink: 0;
        }

        .topbar-right {
            display: flex;
            align-items: center;
            gap: 18px;
            font-weight: 600;
            flex-shrink: 0;
        }

        .topbar-phone {
            color: #FF7849;
            font-weight: 700;
            white-space: nowrap;
        }

        .topbar-phone:hover {
            color: #FFA07D;
        }

        .site-header {
            position: sticky;
            top: 0;
            z-index: 900;
            background-color: rgba(255, 255, 255, 0.98);
            backdrop-filter: blur(8px);
            border-bottom: 1px solid var(--border);
            transition: box-shadow 0.2s ease;
        }

        .site-header.is-scrolled {
            box-shadow: 0 6px 22px rgba(14, 16, 20, 0.08);
        }

        .header-inner {
            display: flex;
            align-items: center;
            justify-content: space-between;
            min-height: 74px;
            padding: 10px 0;
            gap: 16px;
        }

        .brand {
            display: inline-flex;
            align-items: center;
            gap: 11px;
            flex-shrink: 0;
        }

        .brand-mark {
            width: 42px;
            height: 42px;
            border-radius: 10px;
            background-color: var(--ink-900);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
            border: 1px solid rgba(232, 80, 26, 0.35);
            box-shadow: 0 4px 12px rgba(14, 16, 20, 0.14);
        }

        .brand-text {
            display: flex;
            flex-direction: column;
        }

        .brand-title {
            font-family: 'Outfit', sans-serif;
            font-size: 22px;
            font-weight: 800;
            line-height: 1;
            color: var(--ink-900);
            letter-spacing: 0.01em;
            white-space: nowrap;
        }

        .brand-sub {
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 0.12em;
            color: var(--text-muted);
            margin-top: 4px;
            white-space: nowrap;
        }

        .nav-wrap {
            display: flex;
            align-items: center;
            gap: 20px;
        }

        .nav-links {
            display: flex;
            align-items: center;
            gap: 18px;
            list-style: none;
            margin: 0;
            padding: 0;
        }

        .nav-links a {
            font-size: 13.5px;
            font-weight: 600;
            color: var(--text-dark);
            transition: color 0.15s ease;
            white-space: nowrap;
        }

        .nav-links a:hover {
            color: var(--accent);
        }

        .nav-mobile-call {
            display: none;
        }

        .btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            font-family: inherit;
            font-size: 14px;
            font-weight: 700;
            min-height: 44px;
            padding: 11px 20px;
            border-radius: var(--radius-sm);
            border: 1px solid transparent;
            cursor: pointer;
            transition: background-color 0.18s ease, transform 0.15s ease, border-color 0.18s ease, box-shadow 0.18s ease;
            white-space: nowrap;
        }

        .btn:active {
            transform: translateY(1px);
        }

        .btn-accent {
            background-color: var(--accent);
            color: var(--white);
        }

        .btn-accent:hover {
            background-color: var(--accent-hover);
            box-shadow: 0 8px 20px rgba(232, 80, 26, 0.28);
        }

        .btn-outline-light {
            background-color: rgba(20, 23, 29, 0.58);
            color: var(--white);
            border-color: rgba(255, 255, 255, 0.34);
        }

        .btn-outline-light:hover {
            background-color: rgba(255, 255, 255, 0.14);
            border-color: rgba(255, 255, 255, 0.72);
        }

        .btn-dark {
            background-color: var(--ink-900);
            color: var(--white);
        }

        .btn-dark:hover {
            background-color: var(--ink-800);
        }

        .mobile-toggle {
            display: none;
            background: none;
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            min-width: 44px;
            min-height: 44px;
            padding: 8px 10px;
            color: var(--ink-900);
            cursor: pointer;
        }

        .hero {
            position: relative;
            background-color: var(--ink-950);
            color: var(--white);
            overflow: hidden;
        }

        .hero-bg {
            position: absolute;
            inset: 0;
            width: 100%;
            height: 100%;
            object-fit: cover;
            object-position: center center;
        }

        .hero-overlay {
            position: absolute;
            inset: 0;
            background: linear-gradient(
                90deg,
                rgba(14, 16, 20, 0.94) 0%,
                rgba(14, 16, 20, 0.85) 45%,
                rgba(14, 16, 20, 0.38) 76%,
                rgba(14, 16, 20, 0.22) 100%
            );
        }

        .hero-inner {
            position: relative;
            z-index: 2;
            padding: 76px 0 64px;
            max-width: 640px;
        }

        .hero-pill {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            font-size: 11.5px;
            font-weight: 700;
            letter-spacing: 0.12em;
            text-transform: uppercase;
            color: #FF8C61;
            background-color: rgba(232, 80, 26, 0.14);
            border: 1px solid rgba(232, 80, 26, 0.35);
            padding: 6px 12px;
            border-radius: 999px;
            margin-bottom: 18px;
        }

        .hero-title {
            font-family: 'Outfit', sans-serif;
            font-size: clamp(32px, 5.2vw, 56px);
            font-weight: 800;
            line-height: 1.05;
            letter-spacing: -0.025em;
            margin: 0 0 18px;
            color: var(--white);
        }

        .hero-desc {
            font-size: 15.5px;
            line-height: 1.68;
            color: #D7DCE3;
            margin: 0 0 28px;
            max-width: 550px;
        }

        .hero-actions {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 12px;
        }

        .hero-strip {
            position: relative;
            z-index: 2;
            border-top: 1px solid rgba(255, 255, 255, 0.1);
            background-color: rgba(14, 16, 20, 0.78);
            backdrop-filter: blur(6px);
        }

        .hero-strip-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 16px;
            padding: 15px 0;
        }

        .strip-item {
            display: flex;
            align-items: center;
            gap: 10px;
            font-size: 13px;
            font-weight: 600;
            color: #E6E9EF;
        }

        .strip-icon {
            width: 28px;
            height: 28px;
            border-radius: 7px;
            background-color: rgba(232, 80, 26, 0.18);
            color: #FF7849;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }

        .section {
            padding: 70px 0;
        }

        .section-soft {
            background-color: var(--surface-soft);
        }

        .section-head {
            display: flex;
            align-items: flex-end;
            justify-content: space-between;
            gap: 20px;
            margin-bottom: 34px;
        }

        .section-head-note {
            font-size: 14px;
            color: var(--text-muted);
            max-width: 390px;
            margin: 0;
            text-align: right;
        }

        .services-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 24px;
        }

        .service-card {
            background-color: var(--white);
            border: 1px solid var(--border);
            border-radius: var(--radius-md);
            overflow: hidden;
            box-shadow: var(--shadow-sm);
            transition: transform 0.2s ease, box-shadow 0.2s ease, border-color 0.2s ease;
            display: flex;
            flex-direction: column;
        }

        .service-card:hover {
            transform: translateY(-4px);
            box-shadow: var(--shadow-md);
            border-color: #CBD1DC;
        }

        .service-thumb {
            aspect-ratio: 16 / 10;
            overflow: hidden;
            background-color: var(--ink-900);
        }

        .service-thumb img {
            width: 100%;
            height: 100%;
            object-fit: cover;
            transition: transform 0.35s ease;
        }

        .service-card:hover .service-thumb img {
            transform: scale(1.03);
        }

        .service-body {
            padding: 22px;
            display: flex;
            flex-direction: column;
            flex: 1;
        }

        .service-tag {
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.11em;
            color: var(--accent);
            text-transform: uppercase;
            margin-bottom: 6px;
        }

        .service-title {
            font-family: 'Outfit', sans-serif;
            font-size: 21px;
            font-weight: 700;
            line-height: 1.22;
            color: var(--text-dark);
            margin: 0 0 10px;
        }

        .service-desc {
            font-size: 14px;
            color: var(--text-body);
            margin: 0 0 18px;
            flex: 1;
        }

        .service-link {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            font-size: 13.5px;
            font-weight: 700;
            color: var(--text-dark);
            min-height: 36px;
        }

        .service-link:hover {
            color: var(--accent);
        }

        .highlights-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 16px;
            margin-top: 24px;
        }

        .mini-card {
            background-color: var(--surface-soft);
            border: 1px solid var(--border);
            border-radius: var(--radius-md);
            padding: 18px;
        }

        .mini-card h4 {
            font-family: 'Outfit', sans-serif;
            font-size: 16.5px;
            font-weight: 700;
            color: var(--text-dark);
            margin: 0 0 6px;
        }

        .mini-card p {
            font-size: 13.5px;
            color: var(--text-body);
            margin: 0;
        }

        .mid-banner {
            background-color: var(--ink-900);
            color: var(--white);
            padding: 34px 0;
        }

        .mid-banner .eyebrow {
            color: #FF8C61;
            margin-bottom: 4px;
        }

        .mid-banner h2 {
            font-family: 'Outfit', sans-serif;
            font-size: clamp(26px, 3.8vw, 40px);
            font-weight: 800;
            letter-spacing: -0.02em;
            line-height: 1.12;
            margin: 0;
        }

        .feature-split {
            display: grid;
            grid-template-columns: 1fr 1.05fr;
            gap: 44px;
            align-items: center;
        }

        .feature-photo-wrap {
            border-radius: var(--radius-md);
            overflow: hidden;
            box-shadow: var(--shadow-md);
            border: 1px solid var(--border);
        }

        .feature-photo-wrap img {
            width: 100%;
            aspect-ratio: 4 / 3;
            object-fit: cover;
        }

        .feature-content h3 {
            font-family: 'Outfit', sans-serif;
            font-size: clamp(24px, 3.2vw, 34px);
            font-weight: 800;
            line-height: 1.15;
            letter-spacing: -0.02em;
            color: var(--text-dark);
            margin: 0 0 16px;
        }

        .feature-content p {
            font-size: 14.5px;
            color: var(--text-body);
            margin: 0 0 14px;
        }

        .feature-points {
            list-style: none;
            padding: 0;
            margin: 18px 0 24px;
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 10px 16px;
        }

        .feature-points li {
            display: flex;
            align-items: center;
            gap: 9px;
            font-size: 13.5px;
            font-weight: 600;
            color: var(--text-dark);
        }

        .check-badge {
            width: 21px;
            height: 21px;
            border-radius: 50%;
            background-color: var(--accent-soft);
            color: var(--accent);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-weight: 800;
            font-size: 12px;
            flex-shrink: 0;
        }

        .situations-intro {
            max-width: 640px;
            font-size: 14.5px;
            color: var(--text-body);
            margin: 12px 0 30px;
        }

        .situations-grid {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 20px;
        }

        .situation-card {
            background-color: var(--white);
            border: 1px solid var(--border);
            border-left: 4px solid var(--accent);
            border-radius: var(--radius-sm);
            padding: 24px 26px;
            box-shadow: var(--shadow-sm);
        }

        .situation-card h3 {
            font-family: 'Outfit', sans-serif;
            font-size: 20px;
            font-weight: 700;
            color: var(--text-dark);
            margin: 0 0 8px;
        }

        .situation-card p {
            font-size: 14px;
            color: var(--text-body);
            margin: 0;
            line-height: 1.65;
        }

        .regions-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 24px;
            margin-top: 28px;
        }

        .region-box {
            background-color: var(--surface-soft);
            border: 1px solid var(--border);
            border-radius: var(--radius-md);
            padding: 24px;
        }

        .region-box h3 {
            font-family: 'Outfit', sans-serif;
            font-size: 20px;
            font-weight: 700;
            color: var(--text-dark);
            margin: 0 0 14px;
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .region-tag {
            font-size: 11px;
            font-weight: 700;
            background-color: var(--accent-soft);
            color: var(--accent);
            padding: 4px 10px;
            border-radius: 999px;
        }

        .district-list {
            display: flex;
            flex-wrap: wrap;
            gap: 7px;
        }

        .district-chip {
            font-size: 12.5px;
            font-weight: 600;
            color: var(--text-dark);
            background-color: var(--white);
            border: 1px solid var(--border);
            padding: 5px 11px;
            border-radius: 6px;
        }

        .dispatch-grid {
            display: grid;
            grid-template-columns: 1fr 1.05fr;
            gap: 40px;
            align-items: start;
        }

        .steps-list {
            display: flex;
            flex-direction: column;
            gap: 18px;
            margin-top: 24px;
        }

        .step-row {
            display: flex;
            gap: 16px;
            align-items: flex-start;
        }

        .step-num {
            width: 36px;
            height: 36px;
            border-radius: 8px;
            background-color: var(--ink-900);
            color: #FF8C61;
            font-family: 'Outfit', sans-serif;
            font-size: 18px;
            font-weight: 800;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }

        .step-row h4 {
            margin: 0 0 4px;
            font-size: 15.5px;
            font-weight: 700;
            color: var(--text-dark);
        }

        .step-row p {
            margin: 0;
            font-size: 14px;
            color: var(--text-body);
        }

        .notice-box {
            margin-top: 26px;
            padding: 16px 18px;
            background-color: var(--accent-soft);
            border: 1px solid rgba(232, 80, 26, 0.25);
            border-radius: var(--radius-md);
            font-size: 13.5px;
            color: var(--text-dark);
        }

        .dispatch-card {
            background-color: var(--ink-900);
            color: var(--white);
            border-radius: var(--radius-lg);
            padding: 30px;
            box-shadow: var(--shadow-lg);
        }

        .dispatch-card h3 {
            font-family: 'Outfit', sans-serif;
            font-size: 26px;
            font-weight: 800;
            margin: 0 0 6px;
            color: var(--white);
        }

        .dispatch-card > p {
            font-size: 14px;
            color: #C7CDD6;
            margin: 0 0 22px;
        }

        .form-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 14px;
        }

        .form-group {
            display: flex;
            flex-direction: column;
            gap: 6px;
        }

        .form-group.full {
            grid-column: 1 / -1;
        }

        .form-group label {
            font-size: 12.5px;
            font-weight: 600;
            color: #E2E6ED;
        }

        .form-control {
            width: 100%;
            min-height: 44px;
            background-color: rgba(255, 255, 255, 0.07);
            border: 1px solid rgba(255, 255, 255, 0.18);
            border-radius: var(--radius-sm);
            padding: 10px 13px;
            color: var(--white);
            font-family: inherit;
            font-size: 14px;
            outline: none;
            transition: border-color 0.15s ease, background-color 0.15s ease;
        }

        .form-control::placeholder {
            color: #939AA8;
        }

        .form-control option {
            background-color: var(--ink-900);
            color: var(--white);
        }

        .form-control:focus {
            border-color: var(--accent);
            background-color: rgba(255, 255, 255, 0.11);
        }

        .form-actions-row {
            margin-top: 6px;
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
        }

        .form-alert {
            padding: 14px 16px;
            border-radius: var(--radius-sm);
            font-size: 13.5px;
            margin-bottom: 16px;
        }

        .form-alert-error {
            background-color: rgba(239, 68, 68, 0.18);
            border: 1px solid rgba(239, 68, 68, 0.45);
            color: #FECACA;
        }

        .form-alert-success {
            background-color: rgba(34, 197, 94, 0.16);
            border: 1px solid rgba(34, 197, 94, 0.45);
            color: #DCFCE7;
        }

        .hp-field {
            position: absolute;
            left: -9999px;
            opacity: 0;
            pointer-events: none;
        }

        .faq-list {
            max-width: 860px;
            margin-top: 26px;
            display: flex;
            flex-direction: column;
            gap: 12px;
        }

        .faq-item {
            background-color: var(--white);
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            overflow: hidden;
        }

        .faq-item summary {
            list-style: none;
            min-height: 54px;
            padding: 16px 20px;
            font-size: 15px;
            font-weight: 700;
            color: var(--text-dark);
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
        }

        .faq-item summary::-webkit-details-marker {
            display: none;
        }

        .faq-plus {
            width: 24px;
            height: 24px;
            border-radius: 50%;
            background-color: var(--surface-soft);
            color: var(--text-dark);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-weight: 700;
            flex-shrink: 0;
            transition: transform 0.2s ease, background-color 0.2s ease, color 0.2s ease;
        }

        .faq-item[open] .faq-plus {
            background-color: var(--accent);
            color: var(--white);
            transform: rotate(45deg);
        }

        .faq-answer {
            padding: 14px 20px 18px;
            font-size: 14.5px;
            color: var(--text-body);
            border-top: 1px solid var(--surface-soft);
        }

        .cta-strip {
            background-color: var(--accent);
            color: var(--white);
            padding: 38px 0;
        }

        .cta-strip-inner {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 24px;
            flex-wrap: wrap;
        }

        .cta-strip h2 {
            font-family: 'Outfit', sans-serif;
            font-size: clamp(24px, 3.4vw, 36px);
            font-weight: 800;
            margin: 0 0 4px;
            line-height: 1.12;
        }

        .cta-strip p {
            margin: 0;
            font-size: 15px;
            font-weight: 500;
            color: rgba(255, 255, 255, 0.92);
        }

        .cta-strip-actions {
            display: flex;
            gap: 12px;
            flex-wrap: wrap;
        }

        .site-footer {
            background-color: var(--ink-950);
            color: #9CA3AF;
            padding: 52px 0 24px;
            font-size: 14px;
        }

        .footer-grid {
            display: grid;
            grid-template-columns: 1.4fr 1fr 1fr;
            gap: 36px;
            padding-bottom: 34px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.08);
        }

        .footer-brand-title {
            font-family: 'Outfit', sans-serif;
            font-size: 22px;
            font-weight: 800;
            color: var(--white);
        }

        .footer-col h4 {
            font-family: 'Outfit', sans-serif;
            font-size: 16px;
            font-weight: 700;
            color: var(--white);
            margin: 0 0 14px;
        }

        .footer-links {
            list-style: none;
            padding: 0;
            margin: 0;
            display: flex;
            flex-direction: column;
            gap: 9px;
        }

        .footer-links a:hover {
            color: #FF8C61;
        }

        .footer-bottom {
            padding-top: 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 12px;
            font-size: 13px;
        }

        .wa-widget {
            position: fixed;
            right: 22px;
            bottom: 22px;
            z-index: 999;
            display: flex;
            flex-direction: column;
            align-items: flex-end;
            gap: 12px;
        }

        .wa-popup {
            width: 325px;
            max-height: 80vh;
            overflow-y: auto;
            background-color: var(--white);
            border: 1px solid var(--border);
            border-radius: var(--radius-lg);
            box-shadow: var(--shadow-lg);
            display: none;
        }

        .wa-popup.is-open {
            display: block;
            animation: waSlide 0.18s ease-out;
        }

        @keyframes waSlide {
            from { opacity: 0; transform: translateY(8px) scale(0.97); }
            to   { opacity: 1; transform: translateY(0) scale(1); }
        }

        .wa-popup-header {
            background-color: var(--ink-900);
            color: var(--white);
            padding: 14px 16px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }

        .wa-popup-title {
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .wa-online-dot {
            width: 9px;
            height: 9px;
            border-radius: 50%;
            background-color: #22C55E;
            box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.25);
        }

        .wa-popup-title strong {
            display: block;
            font-size: 14.5px;
            line-height: 1.2;
        }

        .wa-popup-title span {
            font-size: 11.5px;
            color: #C7CDD6;
        }

        .wa-close-btn {
            background: none;
            border: none;
            color: #C7CDD6;
            font-size: 22px;
            line-height: 1;
            cursor: pointer;
            min-width: 36px;
            min-height: 36px;
        }

        .wa-popup-body {
            padding: 14px 16px;
            background-color: var(--surface-soft);
        }

        .wa-bubble {
            background-color: var(--white);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 10px 12px;
            font-size: 13px;
            color: var(--text-body);
            margin-bottom: 11px;
        }

        .wa-presets {
            display: flex;
            flex-wrap: wrap;
            gap: 6px;
            margin-bottom: 10px;
        }

        .wa-preset-btn {
            font-size: 11.5px;
            font-weight: 600;
            background-color: var(--white);
            border: 1px solid var(--border);
            color: var(--text-dark);
            border-radius: 999px;
            padding: 6px 11px;
            cursor: pointer;
        }

        .wa-preset-btn:hover {
            border-color: var(--wa-green);
            color: var(--wa-green);
        }

        .wa-input {
            width: 100%;
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            padding: 10px 11px;
            font-family: inherit;
            font-size: 14px;
            resize: none;
            margin-bottom: 10px;
            color: var(--text-dark);
        }

        .wa-input:focus {
            outline: none;
            border-color: var(--wa-green);
        }

        .wa-send-btn {
            width: 100%;
            min-height: 44px;
            background-color: var(--wa-green);
            color: var(--white);
            border: none;
            border-radius: var(--radius-sm);
            padding: 11px 14px;
            font-size: 13.5px;
            font-weight: 700;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
        }

        .wa-send-btn:hover {
            background-color: var(--wa-green-hover);
        }

        .wa-fab {
            display: inline-flex;
            align-items: center;
            gap: 10px;
            background-color: var(--wa-green);
            color: var(--white);
            border: none;
            border-radius: 999px;
            padding: 13px 20px;
            font-family: inherit;
            font-size: 14px;
            font-weight: 700;
            cursor: pointer;
            box-shadow: 0 10px 26px rgba(22, 163, 74, 0.35);
            transition: transform 0.18s ease, background-color 0.18s ease;
        }

        .wa-fab:hover {
            background-color: var(--wa-green-hover);
            transform: translateY(-2px);
        }

        @media (max-width: 1024px) {
            .nav-links {
                display: none;
                position: absolute;
                top: 100%;
                left: 0;
                right: 0;
                background-color: var(--white);
                border-bottom: 1px solid var(--border);
                flex-direction: column;
                align-items: stretch;
                padding: 14px 20px 20px;
                gap: 4px;
                box-shadow: var(--shadow-md);
            }
            .nav-links.is-open {
                display: flex;
            }
            .nav-links a {
                display: block;
                padding: 10px 4px;
                font-size: 15px;
                border-bottom: 1px solid var(--surface-soft);
            }
            .nav-links li:last-child a {
                border-bottom: none;
            }
            .mobile-toggle {
                display: inline-flex;
                align-items: center;
                justify-content: center;
            }
        }

        @media (max-width: 980px) {
            .services-grid,
            .highlights-grid {
                grid-template-columns: repeat(2, 1fr);
            }
            .feature-split,
            .dispatch-grid,
            .regions-grid,
            .footer-grid {
                grid-template-columns: 1fr;
            }
            .section-head {
                flex-direction: column;
                align-items: flex-start;
            }
            .section-head-note {
                text-align: left;
            }
        }

        @media (max-width: 768px) {
            .topbar-inner {
                padding: 6px 0;
                font-size: 11.5px;
                gap: 8px;
            }
            .topbar-left span:not(.topbar-dot) {
                display: none;
            }
            .topbar-left::after {
                content: 'İstanbul 7/24 Motor Kurtarıcı';
                font-weight: 600;
            }
            .topbar-right {
                gap: 12px;
            }
            .header-call-btn {
                padding: 10px 14px;
                font-size: 13px;
            }
            .section {
                padding: 52px 0;
            }
            .hero-inner {
                padding: 48px 0 40px;
            }
            .hero-overlay {
                background: linear-gradient(
                    180deg,
                    rgba(14, 16, 20, 0.9) 0%,
                    rgba(14, 16, 20, 0.84) 60%,
                    rgba(14, 16, 20, 0.94) 100%
                );
            }
            .hero-strip-grid,
            .services-grid,
            .situations-grid,
            .highlights-grid,
            .form-grid,
            .feature-points {
                grid-template-columns: 1fr;
            }
            .situation-card {
                padding: 20px;
            }
            .region-box {
                padding: 18px;
            }
            .wa-widget {
                right: 12px;
                bottom: 12px;
            }
            .wa-popup {
                width: calc(100vw - 24px);
                max-width: 340px;
            }
            .wa-fab-label {
                display: none;
            }
            .wa-fab {
                padding: 14px;
            }
        }

        @media (max-width: 520px) {
            .container {
                padding: 0 16px;
            }
            .topbar-right a:first-child {
                display: none;
            }
            .header-call-btn {
                display: none;
            }
            .nav-mobile-call {
                display: list-item;
                margin-top: 8px;
            }
            .nav-mobile-call a {
                background-color: var(--accent);
                color: var(--white);
                border-radius: var(--radius-sm);
                text-align: center;
                padding: 12px 14px;
                border-bottom: none;
            }
            .brand-title {
                font-size: 20px;
            }
            .brand-sub {
                font-size: 9px;
                letter-spacing: 0.1em;
            }
            .dispatch-card {
                padding: 22px 16px;
            }
            .hero-actions .btn,
            .form-actions-row .btn,
            .cta-strip-actions .btn {
                width: 100%;
            }
            .cta-strip-actions {
                width: 100%;
            }
        }
    </style>
</head>
<body>

    <div class="topbar">
        <div class="container topbar-inner">
            <div class="topbar-left">
                <span class="topbar-dot" aria-hidden="true"></span>
                <span>İstanbul İçi 7/24 Sadece Motosiklet Kurtarıcı ve Çekici Hizmeti</span>
            </div>
            <div class="topbar-right">
                <a href="<?= e($defaultWaUrl) ?>" target="_blank" rel="noopener noreferrer">WhatsApp Konum</a>
                <a href="<?= e($phoneHref) ?>" class="topbar-phone"><?= e($phoneDisplay) ?></a>
            </div>
        </div>
    </div>

    <header class="site-header" id="siteHeader">
        <div class="container header-inner">
            <a href="#anasayfa" class="brand" aria-label="<?= e($siteName) ?> Anasayfa">
                <span class="brand-mark" aria-hidden="true">
                    <svg width="24" height="24" viewBox="0 0 64 64" fill="none">
                        <path d="M14 14h36v8H24v6h22v8H24v6h26v8H14z" fill="#E8501A"/>
                    </svg>
                </span>
                <span class="brand-text">
                    <span class="brand-title">EDE SERVİS</span>
                    <span class="brand-sub"><?= e($siteTagline) ?></span>
                </span>
            </a>

            <nav class="nav-wrap" aria-label="Ana Menü">
                <ul class="nav-links" id="navLinks">
                    <li><a href="#anasayfa">Anasayfa</a></li>
                    <li><a href="#hizmetler">Çekici Hizmeti</a></li>
                    <li><a href="#ekipman">Taşıma Sistemi</a></li>
                    <li><a href="#durumlar">Durumlar</a></li>
                    <li><a href="#bolgeler">İstanbul İlçeleri</a></li>
                    <li><a href="#talep">Çekici Çağır</a></li>
                    <li class="nav-mobile-call"><a href="<?= e($phoneHref) ?>">Hemen Ara · <?= e($phoneDisplay) ?></a></li>
                </ul>

                <a href="<?= e($phoneHref) ?>" class="btn btn-accent header-call-btn">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z"/></svg>
                    <?= e($phoneDisplay) ?>
                </a>

                <button type="button" class="mobile-toggle" id="mobileToggle" aria-label="Menüyü Aç/Kapat" aria-expanded="false">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
                </button>
            </nav>
        </div>
    </header>

    <main>
        <section class="hero" id="anasayfa">
            <img src="images/hero-moto.jpg" alt="Ede Servis İstanbul Motosiklet Kurtarıcı ve Çekici" class="hero-bg" fetchpriority="high">
            <div class="hero-overlay" aria-hidden="true"></div>

            <div class="container">
                <div class="hero-inner">
                    <span class="hero-pill">Sadece İstanbul İçi • Tamir Değil, Sadece Çekici</span>
                    <h1 class="hero-title">
                        İstanbul 7/24<br>
                        Motosiklet Kurtarıcı ve<br>
                        Çekici Hizmeti
                    </h1>
                    <p class="hero-desc">
                        Tamir veya mekanik işlem değil; yalnızca motosikletinizi İstanbul içinde bulunduğu noktadan alıp istediğiniz servise, eve ya da adrese güvenle çekiyoruz.
                    </p>
                    <div class="hero-actions">
                        <a href="<?= e($phoneHref) ?>" class="btn btn-accent">
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z"/></svg>
                            Hemen Ara · <?= e($phoneDisplay) ?>
                        </a>
                        <a href="#bolgeler" class="btn btn-outline-light">İstanbul Hizmet İlçeleri</a>
                    </div>
                </div>
            </div>

            <div class="hero-strip">
                <div class="container hero-strip-grid">
                    <div class="strip-item">
                        <span class="strip-icon" aria-hidden="true">
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>
                        </span>
                        <span>Yalnızca İstanbul İçi (Avrupa &amp; Anadolu)</span>
                    </div>
                    <div class="strip-item">
                        <span class="strip-icon" aria-hidden="true">
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                        </span>
                        <span>Sadece Motor Kurtarıcı (Tamir Hizmeti Yok)</span>
                    </div>
                    <div class="strip-item">
                        <span class="strip-icon" aria-hidden="true">
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                        </span>
                        <span>Ön Teker Kızağı &amp; Çiziksiz Sabitleme</span>
                    </div>
                </div>
            </div>
        </section>

        <section class="section" id="hizmetler">
            <div class="container">
                <div class="section-head">
                    <div>
                        <span class="eyebrow">HİZMET ALANIMIZ</span>
                        <h2 class="section-heading">Sadece Motosiklet Kurtarıcı ve Çekici</h2>
                    </div>
                    <p class="section-head-note">
                        Tamir veya yol kenarı onarım yapmıyoruz. İstanbul içinde motorunuzu bulunduğu yerden alıp gitmesi gereken adrese çekiyoruz.
                    </p>
                </div>

                <div class="services-grid">
                    <?php foreach ($services as $svc): ?>
                        <article class="service-card">
                            <div class="service-thumb">
                                <img src="<?= e($svc['image']) ?>" alt="<?= e($svc['alt']) ?>" loading="lazy">
                            </div>
                            <div class="service-body">
                                <span class="service-tag"><?= e($svc['tag']) ?></span>
                                <h3 class="service-title"><?= e($svc['title']) ?></h3>
                                <p class="service-desc"><?= e($svc['desc']) ?></p>
                                <a href="<?= e($phoneHref) ?>" class="service-link">
                                    <?= e($phoneDisplay) ?> · Çekici Çağır
                                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
                                </a>
                            </div>
                        </article>
                    <?php endforeach; ?>
                </div>

                <div class="highlights-grid">
                    <?php foreach ($highlights as $hl): ?>
                        <div class="mini-card">
                            <h4><?= e($hl['title']) ?></h4>
                            <p><?= e($hl['desc']) ?></p>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
        </section>

        <div class="mid-banner" id="ekipman">
            <div class="container">
                <span class="eyebrow">EDE SERVİS • İSTANBUL</span>
                <h2>Noktadan Noktaya Güvenli Motosiklet Çekimi</h2>
            </div>
        </div>

        <section class="section">
            <div class="container feature-split">
                <div class="feature-photo-wrap">
                    <img src="images/moto-straps.jpg" alt="Ön teker kızağı ve soft kayışlarla sabitlenmiş motosiklet" loading="lazy">
                </div>

                <div class="feature-content">
                    <span class="eyebrow">TAŞIMA SİSTEMİMİZ</span>
                    <h3>Motorunuzu Bir Noktadan Diğerine Hasarsız Şekilde Çekiyoruz</h3>
                    <p>
                        Ede Servis’te mekanik müdahale ya da tamir yapılmaz; tüm ekipmanımız motosikleti bulunduğu yerden alıp seçtiğiniz servise, galeriye veya eve çiziksiz teslim etmek üzere kuruludur.
                    </p>
                    <p>
                        Yükleme sırasında motosikletin ön tekeri çelik tekerlek kızağına sabitlenir. Alt şasi ve tutunma noktalarından geçirilen yumuşak tekstil kayışlar sayesinde grenaj, gidon ve aynalara baskı binmez.
                    </p>

                    <ul class="feature-points">
                        <li>
                            <span class="check-badge" aria-hidden="true">✓</span>
                            <span>Alçak Açılı Yükleme Rampası</span>
                        </li>
                        <li>
                            <span class="check-badge" aria-hidden="true">✓</span>
                            <span>Çelik Ön Tekerlek Kızağı</span>
                        </li>
                        <li>
                            <span class="check-badge" aria-hidden="true">✓</span>
                            <span>Grenaja Temassız Soft Kayış</span>
                        </li>
                        <li>
                            <span class="check-badge" aria-hidden="true">✓</span>
                            <span>İstanbul İçi Direkt Teslimat</span>
                        </li>
                    </ul>

                    <div class="hero-actions">
                        <a href="<?= e($phoneHref) ?>" class="btn btn-accent">
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z"/></svg>
                            Ara: <?= e($phoneDisplay) ?>
                        </a>
                        <a href="<?= e($defaultWaUrl) ?>" target="_blank" rel="noopener noreferrer" class="btn btn-dark">
                            WhatsApp'tan Konum Gönder
                        </a>
                    </div>
                </div>
            </div>
        </section>

        <section class="section section-soft" id="durumlar">
            <div class="container">
                <span class="eyebrow">NE ZAMAN ARAYABİLİRSİNİZ?</span>
                <h2 class="section-heading">Motor Kurtarıcı Gerektiren Başlıca Durumlar</h2>
                <p class="situations-intro">
                    Motosikletiniz yürümüyorsa veya farklı bir adrese taşınması gerekiyorsa bulunduğunuz ilçeyi ve bırakılacak adresi iletmeniz yeterlidir.
                </p>

                <div class="situations-grid">
                    <?php foreach ($situations as $item): ?>
                        <article class="situation-card">
                            <h3><?= e($item['title']) ?></h3>
                            <p><?= e($item['text']) ?></p>
                        </article>
                    <?php endforeach; ?>
                </div>
            </div>
        </section>

        <section class="section" id="bolgeler">
            <div class="container">
                <div class="section-head">
                    <div>
                        <span class="eyebrow">HİZMET BÖLGESİ</span>
                        <h2 class="section-heading">Sadece İstanbul İçi Tüm İlçeler</h2>
                    </div>
                    <p class="section-head-note">
                        Şehirler arası taşıma değil, İstanbul Avrupa ve Anadolu Yakası içinde hızlı motor çekici desteği sağlıyoruz.
                    </p>
                </div>

                <div class="regions-grid">
                    <div class="region-box">
                        <h3>
                            Avrupa Yakası
                            <span class="region-tag">25 İlçe</span>
                        </h3>
                        <div class="district-list">
                            <?php foreach ($europeDistricts as $dist): ?>
                                <span class="district-chip"><?= e($dist) ?></span>
                            <?php endforeach; ?>
                        </div>
                    </div>

                    <div class="region-box">
                        <h3>
                            Anadolu Yakası
                            <span class="region-tag">14 İlçe</span>
                        </h3>
                        <div class="district-list">
                            <?php foreach ($anatoliaDistricts as $dist): ?>
                                <span class="district-chip"><?= e($dist) ?></span>
                            <?php endforeach; ?>
                        </div>
                    </div>
                </div>
            </div>
        </section>

        <section class="section section-soft" id="talep">
            <div class="container dispatch-grid">
                <div>
                    <span class="eyebrow">NASIL İLERLİYOR?</span>
                    <h2 class="section-heading">3 Adımda İstanbul İçi Motor Çekimi</h2>

                    <div class="steps-list">
                        <div class="step-row">
                            <span class="step-num">1</span>
                            <div>
                                <h4>Konumu ve Bırakılacak Adresi Paylaşın</h4>
                                <p><?= e($phoneDisplay) ?> hattımızı arayın veya yandaki formdan alınacak/bırakılacak İstanbul ilçesini yazın.</p>
                            </div>
                        </div>
                        <div class="step-row">
                            <span class="step-num">2</span>
                            <div>
                                <h4>Sabit Ücret ve Varış Dakikasını Öğrenin</h4>
                                <p>Yola çıkmadan önce çekici ücretini ve aracın yanınıza ulaşacağı tahmini süreyi netleştirin.</p>
                            </div>
                        </div>
                        <div class="step-row">
                            <span class="step-num">3</span>
                            <div>
                                <h4>Güvenli Yükleme ve Adrese Teslim</h4>
                                <p>Motosikletiniz ön teker kızağı ve yumuşak kayışlarla sabitlenip istediğiniz servis veya adrese bırakılır.</p>
                            </div>
                        </div>
                    </div>

                    <div class="notice-box">
                        <strong>Önemli Bilgi:</strong> Ede Servis tamirhane veya yol kenarı tamircisi değildir; yalnızca motosikletinizi bulunduğu yerden başka bir noktaya çeken özel motor kurtarıcıdır.
                    </div>
                </div>

                <div class="dispatch-card">
                    <h3>Hızlı Motor Kurtarıcı Talebi</h3>
                    <p>İstanbul içi konum bilgilerinizi girin, WhatsApp üzerinden hazır mesaj olarak hemen iletin.</p>

                    <?php if (!empty($formErrors)): ?>
                        <div class="form-alert form-alert-error">
                            <?php foreach ($formErrors as $err): ?>
                                <div><?= e($err) ?></div>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>

                    <?php if ($formSubmitted && $generatedWaUrl !== ''): ?>
                        <div class="form-alert form-alert-success">
                            <strong>Bilgiler hazırlandı.</strong> Aşağıdaki butondan doğrudan WhatsApp’a aktarabilirsiniz.
                            <div style="margin-top: 12px; display: flex; gap: 10px; flex-wrap: wrap;">
                                <a href="<?= e($generatedWaUrl) ?>" target="_blank" rel="noopener noreferrer" class="btn btn-accent">WhatsApp'ta Gönder</a>
                                <a href="<?= e($phoneHref) ?>" class="btn btn-outline-light">Ara: <?= e($phoneDisplay) ?></a>
                            </div>
                        </div>
                    <?php endif; ?>

                    <form method="post" action="#talep" id="dispatchForm">
                        <input type="hidden" name="action" value="quick_dispatch">
                        <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                        <input type="text" name="website_check" class="hp-field" tabindex="-1" autocomplete="off" aria-hidden="true">

                        <div class="form-grid">
                            <div class="form-group">
                                <label for="moto_type">Motosiklet Tipi</label>
                                <select id="moto_type" name="moto_type" class="form-control">
                                    <?php foreach ($allowedMotoTypes as $opt): ?>
                                        <option value="<?= e($opt) ?>" <?= $formData['moto_type'] === $opt ? 'selected' : '' ?>><?= e($opt) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>

                            <div class="form-group">
                                <label for="reason">Çekim Nedeni</label>
                                <select id="reason" name="reason" class="form-control">
                                    <?php foreach ($allowedReasons as $opt): ?>
                                        <option value="<?= e($opt) ?>" <?= $formData['reason'] === $opt ? 'selected' : '' ?>><?= e($opt) ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </div>

                            <div class="form-group full">
                                <label for="pickup">Alınacak Yer (İstanbul İlçe / Konum) *</label>
                                <input type="text" id="pickup" name="pickup" maxlength="120" class="form-control" required placeholder="Örn: Beşiktaş Barbaros Bulvarı veya Kadıköy Rıhtım" value="<?= e($formData['pickup']) ?>">
                            </div>

                            <div class="form-group full">
                                <label for="dropoff">Bırakılacak Yer (İlçe / Servis / Adres)</label>
                                <input type="text" id="dropoff" name="dropoff" maxlength="120" class="form-control" placeholder="Örn: Ataşehir servis veya Maltepe ev adresi" value="<?= e($formData['dropoff']) ?>">
                            </div>

                            <div class="form-group full">
                                <label for="note">Ek Not (Teker kilitli mi, kapalı garaj mı?)</label>
                                <input type="text" id="note" name="note" maxlength="180" class="form-control" placeholder="Varsa kısa not ekleyebilirsiniz..." value="<?= e($formData['note']) ?>">
                            </div>

                            <div class="form-group full form-actions-row">
                                <button type="submit" class="btn btn-accent" style="flex: 1;">
                                    WhatsApp ile Çekici Çağır
                                </button>
                                <a href="<?= e($phoneHref) ?>" class="btn btn-outline-light">
                                    <?= e($phoneDisplay) ?>
                                </a>
                            </div>
                        </div>
                    </form>
                </div>
            </div>
        </section>

        <section class="section" id="sss">
            <div class="container">
                <span class="eyebrow">SIKÇA SORULANLAR</span>
                <h2 class="section-heading">Merak Edilen Sorular</h2>

                <div class="faq-list">
                    <?php foreach ($faqs as $idx => $faq): ?>
                        <details class="faq-item" <?= $idx === 0 ? 'open' : '' ?>>
                            <summary>
                                <span><?= e($faq['q']) ?></span>
                                <span class="faq-plus" aria-hidden="true">+</span>
                            </summary>
                            <div class="faq-answer">
                                <?= e($faq['a']) ?>
                            </div>
                        </details>
                    <?php endforeach; ?>
                </div>
            </div>
        </section>

        <section class="cta-strip">
            <div class="container cta-strip-inner">
                <div>
                    <h2>İstanbul’da Motorunuz Mu Kaldı?</h2>
                    <p>Sadece motosiklet kurtarıcı hizmeti — 7/24 arayın veya WhatsApp’tan konum paylaşın.</p>
                </div>
                <div class="cta-strip-actions">
                    <a href="<?= e($phoneHref) ?>" class="btn btn-dark">
                        Hemen Ara · <?= e($phoneDisplay) ?>
                    </a>
                    <a href="<?= e($defaultWaUrl) ?>" target="_blank" rel="noopener noreferrer" class="btn" style="background-color: var(--white); color: var(--ink-900);">
                        WhatsApp Mesaj At
                    </a>
                </div>
            </div>
        </section>
    </main>

    <footer class="site-footer">
        <div class="container">
            <div class="footer-grid">
                <div>
                    <div class="brand" style="margin-bottom: 14px;">
                        <span class="brand-mark" aria-hidden="true">
                            <svg width="24" height="24" viewBox="0 0 64 64" fill="none">
                                <path d="M14 14h36v8H24v6h22v8H24v6h26v8H14z" fill="#E8501A"/>
                            </svg>
                        </span>
                        <span class="brand-text">
                            <span class="footer-brand-title">EDE SERVİS</span>
                            <span class="brand-sub" style="color: #9CA3AF;"><?= e($siteTagline) ?></span>
                        </span>
                    </div>
                    <p style="max-width: 360px; margin: 0;">
                        İstanbul içi 7/24 yalnızca motosiklet çekici ve motor kurtarıcı hizmeti. Tamir hizmeti verilmez; motosikletiniz bulunduğu noktadan istediğiniz adrese güvenle çekilir.
                    </p>
                </div>

                <div class="footer-col">
                    <h4>Sayfa Bölümleri</h4>
                    <ul class="footer-links">
                        <li><a href="#anasayfa">Anasayfa</a></li>
                        <li><a href="#hizmetler">Çekici Hizmeti</a></li>
                        <li><a href="#ekipman">Taşıma Sistemi</a></li>
                        <li><a href="#durumlar">Çekim Durumları</a></li>
                        <li><a href="#bolgeler">İstanbul İlçeleri</a></li>
                        <li><a href="#sss">Sıkça Sorulan Sorular</a></li>
                    </ul>
                </div>

                <div class="footer-col">
                    <h4>7/24 İletişim</h4>
                    <ul class="footer-links">
                        <li>Telefon: <a href="<?= e($phoneHref) ?>" style="color: #FF8C61; font-weight: 700;"><?= e($phoneDisplay) ?></a></li>
                        <li>WhatsApp: <a href="<?= e($defaultWaUrl) ?>" target="_blank" rel="noopener noreferrer">Konum &amp; Bilgi Al</a></li>
                        <li>Bölge: Yalnızca İstanbul İçi</li>
                        <li>Kapsam: Sadece Motosiklet Çekici (Tamir Yok)</li>
                    </ul>
                </div>
            </div>

            <div class="footer-bottom">
                <span>&copy; <?= date('Y') ?> <?= e($siteName) ?> — İstanbul Motosiklet Kurtarıcı ve Çekici.</span>
                <span>7/24 Hat: <a href="<?= e($phoneHref) ?>" style="color: #FF8C61; font-weight: 700;"><?= e($phoneDisplay) ?></a></span>
            </div>
        </div>
    </footer>

    <div class="wa-widget" aria-label="WhatsApp Hızlı Destek">
        <div class="wa-popup" id="waPopup" role="dialog" aria-labelledby="waDialogTitle">
            <div class="wa-popup-header">
                <div class="wa-popup-title">
                    <span class="wa-online-dot" aria-hidden="true"></span>
                    <div>
                        <strong id="waDialogTitle">Ede Servis WhatsApp</strong>
                        <span>İstanbul 7/24 Motor Kurtarıcı</span>
                    </div>
                </div>
                <button type="button" class="wa-close-btn" id="waCloseBtn" aria-label="Kapat">&times;</button>
            </div>
            <div class="wa-popup-body">
                <div class="wa-bubble">
                    Merhaba! İstanbul’da bulunduğunuz ilçeyi ve motorunuzun gideceği adresi yazın, hemen fiyat ve süre verelim.
                </div>

                <div class="wa-presets">
                    <button type="button" class="wa-preset-btn" data-preset="İstanbul’da yolda kaldım, motosiklet çekici lazım. Konum paylaşıyorum.">Yolda kaldım</button>
                    <button type="button" class="wa-preset-btn" data-preset="Motorumu bir adresten diğerine çektirmek için fiyat almak istiyorum.">Fiyat al</button>
                    <button type="button" class="wa-preset-btn" data-preset="Motosikletimi servise çektirmek istiyorum.">Servise çektir</button>
                </div>

                <textarea id="waCustomMsg" class="wa-input" rows="3" maxlength="400" placeholder="Mesajınızı yazın...">Merhaba Ede Servis, İstanbul içi motosiklet çekici talebim var.</textarea>

                <button type="button" class="wa-send-btn" id="waSendBtn">
                    <svg width="17" height="17" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M20.52 3.48A11.86 11.86 0 0 0 12.06 0C5.49 0 .14 5.35.14 11.92c0 2.1.55 4.15 1.59 5.96L0 24l6.3-1.65a11.87 11.87 0 0 0 5.75 1.47h.01c6.57 0 11.92-5.35 11.92-11.92 0-3.18-1.24-6.17-3.46-8.42zM12.06 21.8h-.01a9.87 9.87 0 0 1-5.03-1.38l-.36-.21-3.74.98 1-3.65-.24-.37a9.86 9.86 0 0 1-1.51-5.25c0-5.45 4.44-9.89 9.9-9.89 2.64 0 5.13 1.03 7 2.9a9.83 9.83 0 0 1 2.89 7c0 5.45-4.44 9.87-9.9 9.87zm5.43-7.41c-.3-.15-1.76-.87-2.03-.97-.27-.1-.47-.15-.67.15-.2.3-.77.97-.94 1.17-.17.2-.35.22-.65.07-.3-.15-1.26-.46-2.4-1.48-.89-.79-1.49-1.77-1.66-2.07-.17-.3-.02-.46.13-.61.13-.13.3-.35.45-.52.15-.17.2-.3.3-.5.1-.2.05-.37-.02-.52-.08-.15-.67-1.62-.92-2.22-.24-.58-.49-.5-.67-.51h-.57c-.2 0-.52.07-.79.37-.27.3-1.04 1.02-1.04 2.48s1.07 2.88 1.22 3.08c.15.2 2.1 3.21 5.09 4.5.71.31 1.27.49 1.7.63.71.23 1.36.2 1.87.12.57-.09 1.76-.72 2.01-1.42.25-.7.25-1.3.17-1.42-.07-.12-.27-.2-.57-.35z"/></svg>
                    WhatsApp'tan Gönder
                </button>
            </div>
        </div>

        <button type="button" class="wa-fab" id="waFab" aria-label="WhatsApp ile mesaj gönder">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M20.52 3.48A11.86 11.86 0 0 0 12.06 0C5.49 0 .14 5.35.14 11.92c0 2.1.55 4.15 1.59 5.96L0 24l6.3-1.65a11.87 11.87 0 0 0 5.75 1.47h.01c6.57 0 11.92-5.35 11.92-11.92 0-3.18-1.24-6.17-3.46-8.42zM12.06 21.8h-.01a9.87 9.87 0 0 1-5.03-1.38l-.36-.21-3.74.98 1-3.65-.24-.37a9.86 9.86 0 0 1-1.51-5.25c0-5.45 4.44-9.89 9.9-9.89 2.64 0 5.13 1.03 7 2.9a9.83 9.83 0 0 1 2.89 7c0 5.45-4.44 9.87-9.9 9.87zm5.43-7.41c-.3-.15-1.76-.87-2.03-.97-.27-.1-.47-.15-.67.15-.2.3-.77.97-.94 1.17-.17.2-.35.22-.65.07-.3-.15-1.26-.46-2.4-1.48-.89-.79-1.49-1.77-1.66-2.07-.17-.3-.02-.46.13-.61.13-.13.3-.35.45-.52.15-.17.2-.3.3-.5.1-.2.05-.37-.02-.52-.08-.15-.67-1.62-.92-2.22-.24-.58-.49-.5-.67-.51h-.57c-.2 0-.52.07-.79.37-.27.3-1.04 1.02-1.04 2.48s1.07 2.88 1.22 3.08c.15.2 2.1 3.21 5.09 4.5.71.31 1.27.49 1.7.63.71.23 1.36.2 1.87.12.57-.09 1.76-.72 2.01-1.42.25-.7.25-1.3.17-1.42-.07-.12-.27-.2-.57-.35z"/></svg>
            <span class="wa-fab-label">WhatsApp Destek</span>
        </button>
    </div>

    <script>
        (function () {
            const waBase = <?= json_encode($whatsappBaseUrl, $jsonFlags) ?>;

            const header = document.getElementById('siteHeader');
            window.addEventListener('scroll', function () {
                header.classList.toggle('is-scrolled', window.scrollY > 12);
            }, { passive: true });

            const mobileToggle = document.getElementById('mobileToggle');
            const navLinks = document.getElementById('navLinks');
            if (mobileToggle && navLinks) {
                mobileToggle.addEventListener('click', function () {
                    const isOpen = navLinks.classList.toggle('is-open');
                    mobileToggle.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
                });
                navLinks.querySelectorAll('a').forEach(function (link) {
                    link.addEventListener('click', function () {
                        navLinks.classList.remove('is-open');
                        mobileToggle.setAttribute('aria-expanded', 'false');
                    });
                });
            }

            const dispatchForm = document.getElementById('dispatchForm');
            if (dispatchForm) {
                dispatchForm.addEventListener('submit', function (ev) {
                    const pickupEl = document.getElementById('pickup');
                    const pickup = pickupEl ? pickupEl.value.trim() : '';
                    if (!pickup) return;

                    ev.preventDefault();
                    const motoType = document.getElementById('moto_type').value;
                    const reason   = document.getElementById('reason').value;
                    const dropoff  = document.getElementById('dropoff').value.trim();
                    const note     = document.getElementById('note').value.trim();

                    const lines = [
                        'Merhaba Ede Servis, İstanbul içi motosiklet çekici talebim var:',
                        '• Motor Tipi: ' + motoType,
                        '• Çekim Nedeni: ' + reason,
                        '• Alınacak Yer (İstanbul): ' + pickup
                    ];
                    if (dropoff) lines.push('• Bırakılacak Yer: ' + dropoff);
                    if (note)    lines.push('• Ek Bilgi: ' + note);

                    const url = waBase + '?text=' + encodeURIComponent(lines.join('\n'));
                    window.open(url, '_blank', 'noopener,noreferrer');
                });
            }

            const waFab      = document.getElementById('waFab');
            const waPopup    = document.getElementById('waPopup');
            const waCloseBtn = document.getElementById('waCloseBtn');
            const waSendBtn  = document.getElementById('waSendBtn');
            const waCustom   = document.getElementById('waCustomMsg');

            function toggleWaPopup(forceState) {
                const open = typeof forceState === 'boolean'
                    ? forceState
                    : !waPopup.classList.contains('is-open');
                waPopup.classList.toggle('is-open', open);
                if (open && waCustom) {
                    waCustom.focus();
                }
            }

            if (waFab && waPopup) {
                waFab.addEventListener('click', function () {
                    toggleWaPopup();
                });
            }
            if (waCloseBtn) {
                waCloseBtn.addEventListener('click', function () {
                    toggleWaPopup(false);
                });
            }

            document.querySelectorAll('.wa-preset-btn').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    if (waCustom) {
                        waCustom.value = btn.getAttribute('data-preset') || '';
                        waCustom.focus();
                    }
                });
            });

            if (waSendBtn && waCustom) {
                waSendBtn.addEventListener('click', function () {
                    const msg = waCustom.value.trim() || 'Merhaba Ede Servis, İstanbul içi motosiklet çekici hakkında bilgi almak istiyorum.';
                    const url = waBase + '?text=' + encodeURIComponent(msg);
                    window.open(url, '_blank', 'noopener,noreferrer');
                });
            }
        })();
    </script>
</body>
</html>
