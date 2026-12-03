<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Model;

use Magento\Framework\UrlInterface;
use Magento\Store\Model\StoreManagerInterface;

/**
 * Allowed hosts = the configured list plus the base URL hosts of every store view.
 */
class AllowList
{
    private const URL_TYPES = [
        UrlInterface::URL_TYPE_LINK,
        UrlInterface::URL_TYPE_STATIC,
        UrlInterface::URL_TYPE_MEDIA,
    ];

    /** @var Config */
    private $config;

    /** @var StoreManagerInterface */
    private $storeManager;

    /** @var string[]|null */
    private $storeHosts;

    public function __construct(Config $config, StoreManagerInterface $storeManager)
    {
        $this->config = $config;
        $this->storeManager = $storeManager;
    }

    /**
     * @return string[]
     */
    public function getHosts(): array
    {
        return array_values(array_unique(array_merge($this->config->getAllowedDomains(), $this->getStoreHosts())));
    }

    /**
     * @return string[]
     */
    public function getStoreHosts(): array
    {
        if ($this->storeHosts === null) {
            $hosts = [];
            foreach ($this->storeManager->getStores(true) as $store) {
                foreach (self::URL_TYPES as $type) {
                    foreach ([false, true] as $secure) {
                        try {
                            $host = parse_url((string)$store->getBaseUrl($type, $secure), PHP_URL_HOST);
                        } catch (\Throwable $e) {
                            $host = null;
                        }
                        if (is_string($host) && $host !== '') {
                            $hosts[] = strtolower($host);
                        }
                    }
                }
            }
            $this->storeHosts = array_values(array_unique($hosts));
        }
        return $this->storeHosts;
    }
}
