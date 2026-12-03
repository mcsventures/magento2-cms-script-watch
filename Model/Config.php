<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;

/**
 * The scan covers the whole installation, so every value is read at default scope.
 */
class Config
{
    public const PREFIX = 'mconnect_cms_script_watch/';
    public const PATH_ALLOWED_DOMAINS = 'mconnect_cms_script_watch/scan/allowed_domains';
    private const XML_PATH_GENERAL_EMAIL = 'trans_email/ident_general/email';

    /** @var ScopeConfigInterface */
    private $scopeConfig;

    public function __construct(ScopeConfigInterface $scopeConfig)
    {
        $this->scopeConfig = $scopeConfig;
    }

    public function isEnabled(): bool
    {
        return $this->flag('general/enabled');
    }

    public function isScanEnabled(): bool
    {
        return $this->isEnabled() && $this->flag('scan/enabled');
    }

    public function isSaveWatchEnabled(): bool
    {
        return $this->isEnabled() && $this->flag('save_watch/enabled');
    }

    /**
     * Stores > Configuration > Advanced > System > Mail Sending Settings > Disable Email Communications.
     */
    public function isMailSendingDisabled(): bool
    {
        return $this->scopeConfig->isSetFlag('system/smtp/disable');
    }

    public function isAlertEnabled(): bool
    {
        return $this->isEnabled() && $this->flag('alert/enabled');
    }

    public function isLayoutScanEnabled(): bool
    {
        return $this->flag('scan/layout_updates');
    }

    public function isTriggerScanEnabled(): bool
    {
        return $this->flag('scan/triggers');
    }

    public function getBatchSize(): int
    {
        return min(5000, $this->positiveInt('scan/batch_size', 500));
    }

    public function getTimeBudget(): int
    {
        return $this->positiveInt('scan/time_budget', 60);
    }

    public function getRetentionDays(): int
    {
        return $this->positiveInt('log/retention_days', 180);
    }

    public function getMinSeverity(): int
    {
        $value = (int)$this->value('alert/min_severity');
        return ($value >= 1 && $value <= 3) ? $value : 2;
    }

    /**
     * @return string[] core_config_data path patterns, % is a wildcard
     */
    public function getConfigPathPatterns(): array
    {
        $result = [];
        foreach ($this->splitList((string)$this->value('scan/config_paths')) as $pattern) {
            if (preg_match('/^[A-Za-z0-9_\/%]+$/', $pattern)) {
                $result[] = $pattern;
            }
        }
        return array_values(array_unique($result));
    }

    public function isWatchedConfigPath(string $path): bool
    {
        foreach ($this->getConfigPathPatterns() as $pattern) {
            $regex = '/^' . str_replace('%', '.*', preg_quote($pattern, '/')) . '$/';
            if (preg_match($regex, $path)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return string[] lower case host names from the allowlist setting
     */
    public function getAllowedDomains(): array
    {
        $result = [];
        foreach ($this->splitList((string)$this->value('scan/allowed_domains')) as $host) {
            $host = $this->normalizeHost($host);
            if ($host !== '') {
                $result[] = $host;
            }
        }
        return array_values(array_unique($result));
    }

    public function getAllowedDomainsRaw(): string
    {
        return (string)$this->value('scan/allowed_domains');
    }

    public function normalizeHost(string $host): string
    {
        $host = strtolower(trim($host));
        $host = (string)preg_replace('#^[a-z]+://#', '', $host);
        $host = (string)preg_replace('#[/:?].*$#', '', $host);
        $host = ltrim($host, '.');
        if (strpos($host, '*.') === 0) {
            $host = substr($host, 2);
        }
        return preg_match('/^[a-z0-9.-]+$/', $host) ? $host : '';
    }

    public function getSenderIdentity(): string
    {
        $value = trim((string)$this->value('alert/sender'));
        return $value !== '' ? $value : 'general';
    }

    /**
     * @return string[]
     */
    public function getRecipients(): array
    {
        $result = [];
        foreach (explode(',', (string)$this->value('alert/recipients')) as $email) {
            $email = trim($email);
            if ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL)) {
                $result[] = $email;
            }
        }
        if (!$result) {
            $fallback = trim((string)$this->scopeConfig->getValue(self::XML_PATH_GENERAL_EMAIL));
            if ($fallback !== '' && filter_var($fallback, FILTER_VALIDATE_EMAIL)) {
                $result[] = $fallback;
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * @return string[]
     */
    private function splitList(string $value): array
    {
        $parts = preg_split('/[\s,]+/', $value) ?: [];
        return array_values(array_filter(array_map('trim', $parts), 'strlen'));
    }

    /**
     * @return mixed
     */
    private function value(string $path)
    {
        return $this->scopeConfig->getValue(self::PREFIX . $path);
    }

    private function flag(string $path): bool
    {
        return $this->scopeConfig->isSetFlag(self::PREFIX . $path);
    }

    private function positiveInt(string $path, int $default): int
    {
        $value = (int)$this->value($path);
        return $value > 0 ? $value : $default;
    }
}
