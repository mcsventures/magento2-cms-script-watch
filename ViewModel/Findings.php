<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\ViewModel;

use Magento\Framework\App\RequestInterface;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\Stdlib\DateTime\TimezoneInterface;
use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use Mconnect\CmsScriptWatch\Model\Config;
use Mconnect\CmsScriptWatch\Model\Config\Source\Severity;
use Mconnect\CmsScriptWatch\Model\ResourceModel\Finding as FindingResource;
use Mconnect\CmsScriptWatch\Model\ResourceModel\Finding\Collection;
use Mconnect\CmsScriptWatch\Model\ResourceModel\Finding\CollectionFactory;
use Mconnect\CmsScriptWatch\Model\Scanner;

class Findings implements ArgumentInterface
{
    public const PAGE_SIZE = 50;
    public const ROUTE = 'mconnect_scriptwatch/findings/';

    private const SOURCE_LABELS = [
        Scanner::SOURCE_BLOCK => 'CMS block',
        Scanner::SOURCE_PAGE => 'CMS page',
        Scanner::SOURCE_CONFIG => 'Config value',
        Scanner::SOURCE_LAYOUT => 'Layout update',
        Scanner::SOURCE_TRIGGER => 'DB trigger',
    ];

    /** @var CollectionFactory */
    private $collectionFactory;

    /** @var RequestInterface */
    private $request;

    /** @var UrlInterface */
    private $urlBuilder;

    /** @var TimezoneInterface */
    private $timezone;

    /** @var Config */
    private $config;

    /** @var Scanner */
    private $scanner;

    /** @var FindingResource */
    private $findingResource;

    /** @var AuthorizationInterface */
    private $authorization;

    /** @var Collection|null */
    private $collection;

    public function __construct(
        CollectionFactory $collectionFactory,
        RequestInterface $request,
        UrlInterface $urlBuilder,
        TimezoneInterface $timezone,
        Config $config,
        Scanner $scanner,
        FindingResource $findingResource,
        AuthorizationInterface $authorization
    ) {
        $this->collectionFactory = $collectionFactory;
        $this->request = $request;
        $this->urlBuilder = $urlBuilder;
        $this->timezone = $timezone;
        $this->config = $config;
        $this->scanner = $scanner;
        $this->findingResource = $findingResource;
        $this->authorization = $authorization;
    }

    public function isModuleEnabled(): bool
    {
        return $this->config->isEnabled();
    }

    public function canManage(): bool
    {
        return $this->authorization->isAllowed('Mconnect_CmsScriptWatch::manage');
    }

    public function canConfigure(): bool
    {
        return $this->authorization->isAllowed('Mconnect_CmsScriptWatch::config');
    }

    public function getLastFullScan(): string
    {
        $value = $this->scanner->getLastFullScan();
        return $value ? $this->formatDate($value) : (string)__('No complete scan yet');
    }

    /**
     * @return array<int, int>
     */
    public function getOpenCounts(): array
    {
        return $this->findingResource->countOpenBySeverity();
    }

    /**
     * @return array<string, string>
     */
    public function getFilters(): array
    {
        $status = (string)$this->request->getParam('status', 'new');
        $severity = (string)$this->request->getParam('severity', '1');
        $source = (string)$this->request->getParam('source', '');
        $present = (string)$this->request->getParam('present', '');
        return [
            'status' => in_array($status, ['new', 'reviewed', 'all'], true) ? $status : 'new',
            'severity' => in_array($severity, ['1', '2', '3'], true) ? $severity : '1',
            'source' => isset(self::SOURCE_LABELS[$source]) ? $source : '',
            'present' => in_array($present, ['0', '1'], true) ? $present : '',
        ];
    }

    /**
     * @return array<string, string>
     */
    public function getSourceOptions(): array
    {
        return self::SOURCE_LABELS;
    }

    public function getSourceLabel(string $type): string
    {
        return self::SOURCE_LABELS[$type] ?? $type;
    }

    public function getSeverityLabel(int $severity): string
    {
        return Severity::label($severity);
    }

    public function getSeverityClass(int $severity): string
    {
        if ($severity >= Severity::HIGH) {
            return 'grid-severity-critical';
        }
        return $severity === Severity::MEDIUM ? 'grid-severity-major' : 'grid-severity-notice';
    }

    public function getCurrentPage(): int
    {
        $page = (int)$this->request->getParam('p', 1);
        $last = $this->getLastPage();
        if ($page < 1) {
            return 1;
        }
        return $page > $last ? $last : $page;
    }

    public function getTotal(): int
    {
        return (int)$this->getBaseCollection()->getSize();
    }

    public function getLastPage(): int
    {
        return max(1, (int)ceil($this->getTotal() / self::PAGE_SIZE));
    }

    public function getRows(): Collection
    {
        $collection = $this->getBaseCollection();
        $collection->setPageSize(self::PAGE_SIZE);
        $collection->setCurPage($this->getCurrentPage());
        return $collection;
    }

    /**
     * @param array<string, string> $override
     */
    public function getPageUrl(int $page, array $override = []): string
    {
        $params = array_merge($this->getFilters(), $override);
        $params['p'] = $page;
        return $this->urlBuilder->getUrl(self::ROUTE . 'index', ['_query' => array_filter($params, 'strlen')]);
    }

    public function getActionUrl(string $action): string
    {
        return $this->urlBuilder->getUrl(self::ROUTE . $action);
    }

    public function getIndexUrl(): string
    {
        return $this->urlBuilder->getUrl(self::ROUTE . 'index');
    }

    public function getSettingsUrl(): string
    {
        return $this->urlBuilder->getUrl('adminhtml/system_config/edit', ['section' => 'mconnect_cms_script_watch']);
    }

    /**
     * Admin URL where the source can be edited, or '' when there is none.
     */
    public function getSourceUrl(string $type, string $id): string
    {
        $links = [
            Scanner::SOURCE_BLOCK => ['Magento_Cms::block', 'cms/block/edit', ['block_id' => (int)$id]],
            Scanner::SOURCE_PAGE => ['Magento_Cms::save', 'cms/page/edit', ['page_id' => (int)$id]],
            Scanner::SOURCE_CONFIG => ['Magento_Config::config_design', 'theme/design_config/index', []],
            Scanner::SOURCE_LAYOUT => ['Magento_Widget::widget_instance', 'adminhtml/widget_instance/index', []],
        ];
        if (!isset($links[$type]) || !$this->authorization->isAllowed($links[$type][0])) {
            return '';
        }
        return $this->urlBuilder->getUrl($links[$type][1], $links[$type][2]);
    }

    public function formatDate(?string $utc): string
    {
        if (!$utc) {
            return '';
        }
        try {
            return (string)$this->timezone->formatDateTime(
                new \DateTime($utc, new \DateTimeZone('UTC')),
                \IntlDateFormatter::MEDIUM,
                \IntlDateFormatter::MEDIUM
            );
        } catch (\Throwable $e) {
            return $utc . ' UTC';
        }
    }

    private function getBaseCollection(): Collection
    {
        if ($this->collection === null) {
            $filters = $this->getFilters();
            $collection = $this->collectionFactory->create();
            if ($filters['status'] === 'new') {
                $collection->addFieldToFilter('status', FindingResource::STATUS_NEW);
            } elseif ($filters['status'] === 'reviewed') {
                $collection->addFieldToFilter('status', FindingResource::STATUS_REVIEWED);
            }
            $collection->addFieldToFilter('severity', ['gteq' => (int)$filters['severity']]);
            if ($filters['source'] !== '') {
                $collection->addFieldToFilter('source_type', $filters['source']);
            }
            if ($filters['present'] !== '') {
                $collection->addFieldToFilter('is_present', (int)$filters['present']);
            }
            $collection->setOrder('is_present', Collection::SORT_ORDER_DESC);
            $collection->addOrder('severity', Collection::SORT_ORDER_DESC);
            $collection->addOrder('last_seen_at', Collection::SORT_ORDER_DESC);
            $collection->addOrder('finding_id', Collection::SORT_ORDER_DESC);
            $this->collection = $collection;
        }
        return $this->collection;
    }
}
