<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Model;

use Mconnect\CmsScriptWatch\Model\Config\Source\Severity;

/**
 * Pattern rules. Pure string work, no database access.
 *
 * Every detect* method returns a list of hits:
 * ['rule' => string, 'severity' => int, 'domain' => ?string, 'match' => string]
 */
class Detector
{
    public const KIND_HTML = 'html';
    public const KIND_LAYOUT = 'layout';

    private const MAX_HITS_PER_VALUE = 25;
    private const CONTEXT = 80;

    /**
     * Code patterns that have no place in CMS content or design settings on a normal store.
     * rule code => [regex, severity]
     */
    private const CODE_RULES = [
        'eval_call' => ['/\beval\s*\(/i', Severity::HIGH],
        'atob_call' => ['/\batob\s*\(/i', Severity::HIGH],
        'from_char_code' => ['/String\s*\.\s*fromCharCode\s*\(/i', Severity::HIGH],
        'new_function' => ['/\bnew\s+Function\s*\(/i', Severity::HIGH],
        'unescape_call' => ['/\bunescape\s*\(/i', Severity::MEDIUM],
        'known_loader_marker' => ['/\b(fpCode|se_referrer)\b/', Severity::HIGH],
        'webdriver_check' => ['/navigator\s*\.\s*webdriver/i', Severity::HIGH],
        'onclick_injection' => ['/setAttribute\s*\(\s*[\'"]onclick[\'"]/i', Severity::HIGH],
        'local_storage' => ['/\blocalStorage\s*(\.\s*(getItem|setItem)\s*\(|\[)/i', Severity::MEDIUM],
        'websocket' => ['/\bnew\s+WebSocket\s*\(|[\'"]wss:\/\//i', Severity::MEDIUM],
    ];

    /**
     * Extra rules for layout XML stored in the database.
     */
    private const LAYOUT_RULES = [
        'layout_object_argument' => ['/xsi:type\s*=\s*[\'"]object[\'"]/i', Severity::HIGH],
        'layout_assert_class' => ['/\bAssert\\\\/', Severity::HIGH],
        'layout_php_function' => [
            '/>\s*(system|exec|shell_exec|passthru|proc_open|popen|assert|base64_decode|file_put_contents)\s*</i',
            Severity::HIGH
        ],
    ];

    /**
     * @param string $text
     * @param string $kind self::KIND_HTML or self::KIND_LAYOUT
     * @param string[] $allowedHosts lower case hosts; subdomains are allowed too
     * @return array<int, array{rule: string, severity: int, domain: ?string, match: string}>
     */
    public function detect(string $text, string $kind, array $allowedHosts): array
    {
        if (trim($text) === '') {
            return [];
        }
        $hits = [];
        $this->detectExternalSources($text, $allowedHosts, $hits);
        $this->detectRules($text, self::CODE_RULES, $hits);
        $this->detectBase64($text, $allowedHosts, $hits);
        $this->detectInlineScripts($text, $hits);
        if ($kind === self::KIND_LAYOUT) {
            $this->detectRules($text, self::LAYOUT_RULES, $hits);
        }
        return array_slice($this->unique($hits), 0, self::MAX_HITS_PER_VALUE);
    }

    /**
     * Checks one row of information_schema.TRIGGERS.
     *
     * Magento creates triggers named trg_<table>_<time>_<event> whose body only runs
     * INSERT IGNORE INTO <view>_cl (see Framework\Mview\View\Subscription::buildStatement()).
     *
     * @return array<int, array{rule: string, severity: int, domain: ?string, match: string}>
     */
    public function detectTrigger(string $name, string $statement): array
    {
        $hits = [];
        $match = $this->shorten($statement, 600);
        $reasons = [];

        if (preg_match_all('/\bINSERT\s+(IGNORE\s+)?INTO\s+`?([A-Za-z0-9_$]+)`?/i', $statement, $m, PREG_SET_ORDER)) {
            foreach ($m as $insert) {
                if (trim($insert[1]) === '' || substr(strtolower($insert[2]), -3) !== '_cl') {
                    $reasons[] = 'writes to ' . $insert[2];
                }
            }
        }
        $withoutIdentifiers = (string)preg_replace('/`[^`]*`/', '``', $statement);
        if (preg_match('/\b(UPDATE|DELETE|REPLACE|CALL|CONCAT|PREPARE|EXECUTE|OUTFILE|LOAD_FILE)\b/i', $withoutIdentifiers, $k)) {
            $reasons[] = 'uses ' . strtoupper($k[1]);
        }
        if (preg_match('/<script|https?:\/\/|\.js\b|base64/i', $statement, $k)) {
            $reasons[] = 'contains ' . $k[0];
        }

        if ($reasons) {
            $hits[] = [
                'rule' => 'trigger_suspicious_body',
                'severity' => Severity::HIGH,
                'domain' => $this->firstHost($statement),
                'match' => implode(', ', array_unique($reasons)) . ' | ' . $match,
            ];
        } elseif (strpos(strtolower($name), 'trg_') !== 0) {
            $hits[] = [
                'rule' => 'trigger_unknown_name',
                'severity' => Severity::MEDIUM,
                'domain' => null,
                'match' => $match,
            ];
        }
        return $hits;
    }

    public function isAllowedHost(string $host, array $allowedHosts): bool
    {
        $host = strtolower($host);
        foreach ($allowedHosts as $allowed) {
            if ($allowed === '') {
                continue;
            }
            if ($host === $allowed || substr($host, -strlen('.' . $allowed)) === '.' . $allowed) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array<int, array<string, mixed>> $hits
     */
    private function detectExternalSources(string $text, array $allowedHosts, array &$hits): void
    {
        $pattern = '/<(script|iframe)\b[^>]*?\bsrc\s*=\s*[\'"]?\s*((?:https?:)?\/\/[^\'"\s>]+)/i';
        if (!preg_match_all($pattern, $text, $m, PREG_SET_ORDER)) {
            return;
        }
        foreach ($m as $source) {
            $url = $source[2];
            $host = $this->hostOf($url);
            if ($host === '' || $this->isAllowedHost($host, $allowedHosts)) {
                continue;
            }
            $isScript = strtolower($source[1]) === 'script';
            $hits[] = [
                'rule' => $isScript ? 'external_script' : 'external_iframe',
                'severity' => $isScript ? Severity::HIGH : Severity::MEDIUM,
                'domain' => $host,
                'match' => $this->shorten($url, 300),
            ];
        }
    }

    /**
     * @param array<string, array{0: string, 1: int}> $rules
     * @param array<int, array<string, mixed>> $hits
     */
    private function detectRules(string $text, array $rules, array &$hits): void
    {
        foreach ($rules as $code => $rule) {
            if (preg_match($rule[0], $text, $m, PREG_OFFSET_CAPTURE)) {
                $hits[] = [
                    'rule' => $code,
                    'severity' => $rule[1],
                    'domain' => null,
                    'match' => $this->context($text, (int)$m[0][1], strlen($m[0][0])),
                ];
            }
        }
    }

    /**
     * Looks for base64 text that decodes to a URL, a script tag or a .js file name.
     *
     * @param array<int, array<string, mixed>> $hits
     */
    private function detectBase64(string $text, array $allowedHosts, array &$hits): void
    {
        // Image data URIs are base64 too, and an image tag cannot run script, so leave them out.
        $text = (string)preg_replace('#data:image/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]+#i', ' ', $text);
        if (!preg_match_all('/[A-Za-z0-9+\/]{20,4096}={0,2}/', $text, $m)) {
            return;
        }
        $checked = 0;
        foreach (array_unique($m[0]) as $candidate) {
            if (++$checked > 50) {
                break;
            }
            $decoded = base64_decode($candidate, true);
            if ($decoded === false || $decoded === '' || !preg_match('/^[\x09\x0A\x0D\x20-\x7E]+$/', $decoded)) {
                continue;
            }
            if (!preg_match('/(?:https?:)?\/\/[a-z0-9.-]+\.[a-z]{2,}|<script|\.js\b|[a-z0-9-]+\.(?:com|net|org|top|click|xyz|pw|ru|info|shop|online|site)\b/i', $decoded)) {
                continue;
            }
            $host = $this->firstHost($decoded);
            if ($host !== null && $this->isAllowedHost($host, $allowedHosts) && stripos($decoded, '<script') === false) {
                continue;
            }
            $hits[] = [
                'rule' => 'base64_hidden_url',
                'severity' => Severity::HIGH,
                'domain' => $host,
                'match' => $this->shorten($candidate, 120) . ' => ' . $this->shorten($decoded, 160),
            ];
        }
    }

    /**
     * Lists inline script blocks (no src) as low severity, so the grid shows every script on record.
     *
     * @param array<int, array<string, mixed>> $hits
     */
    private function detectInlineScripts(string $text, array &$hits): void
    {
        if (!preg_match_all('/<script\b([^>]*)>(.*?)<\/script\s*>/is', $text, $m, PREG_SET_ORDER)) {
            return;
        }
        foreach ($m as $script) {
            if (preg_match('/\bsrc\s*=/i', $script[1])) {
                continue;
            }
            $body = trim((string)preg_replace('/\s+/', ' ', $script[2]));
            if ($body === '') {
                continue;
            }
            $hits[] = [
                'rule' => 'inline_script',
                'severity' => Severity::LOW,
                'domain' => null,
                'match' => $this->shorten($body, 300),
            ];
        }
    }

    private function hostOf(string $url): string
    {
        if (strpos($url, '//') === 0) {
            $url = 'https:' . $url;
        }
        $host = parse_url($url, PHP_URL_HOST);
        return is_string($host) ? strtolower($host) : '';
    }

    private function firstHost(string $text): ?string
    {
        if (preg_match('/(?:https?:)?\/\/([a-z0-9.-]+\.[a-z]{2,})/i', $text, $m)) {
            return strtolower($m[1]);
        }
        if (preg_match('/\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|top|click|xyz|pw|ru|info|shop|online|site))\b/i', $text, $m)) {
            return strtolower($m[1]);
        }
        return null;
    }

    private function context(string $text, int $offset, int $length): string
    {
        $start = max(0, $offset - self::CONTEXT);
        $piece = mb_strcut($text, $start, $length + 2 * self::CONTEXT, 'UTF-8');
        return $this->shorten((string)preg_replace('/\s+/', ' ', $piece), 300);
    }

    private function shorten(string $text, int $max): string
    {
        $text = trim($text);
        if (strlen($text) <= $max) {
            return $text;
        }
        return mb_strcut($text, 0, $max, 'UTF-8') . '...';
    }

    /**
     * @param array<int, array<string, mixed>> $hits
     * @return array<int, array<string, mixed>>
     */
    private function unique(array $hits): array
    {
        $seen = [];
        $result = [];
        foreach ($hits as $hit) {
            $key = $hit['rule'] . '|' . $hit['match'];
            if (!isset($seen[$key])) {
                $seen[$key] = true;
                $result[] = $hit;
            }
        }
        return $result;
    }
}
