<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Model;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\FlagManager;
use Mconnect\CmsScriptWatch\Model\ResourceModel\Finding as FindingResource;
use Psr\Log\LoggerInterface;

/**
 * Walks the database sources in batches and records findings. Read-only on every source table.
 */
class Scanner
{
    public const SOURCE_BLOCK = 'cms_block';
    public const SOURCE_PAGE = 'cms_page';
    public const SOURCE_CONFIG = 'config';
    public const SOURCE_LAYOUT = 'layout_update';
    public const SOURCE_TRIGGER = 'db_trigger';

    public const FLAG_CURSOR = 'mconnect_cmsscriptwatch_cursor';
    public const FLAG_LAST_FULL = 'mconnect_cmsscriptwatch_last_full_scan';

    private const ORDER = [
        self::SOURCE_BLOCK,
        self::SOURCE_PAGE,
        self::SOURCE_CONFIG,
        self::SOURCE_LAYOUT,
        self::SOURCE_TRIGGER,
    ];

    /** @var ResourceConnection */
    private $resource;

    /** @var FindingResource */
    private $findingResource;

    /** @var Detector */
    private $detector;

    /** @var AllowList */
    private $allowList;

    /** @var Config */
    private $config;

    /** @var FlagManager */
    private $flagManager;

    /** @var LoggerInterface */
    private $logger;

    /** @var string[]|null */
    private $hosts;

    public function __construct(
        ResourceConnection $resource,
        FindingResource $findingResource,
        Detector $detector,
        AllowList $allowList,
        Config $config,
        FlagManager $flagManager,
        LoggerInterface $logger
    ) {
        $this->resource = $resource;
        $this->findingResource = $findingResource;
        $this->detector = $detector;
        $this->allowList = $allowList;
        $this->config = $config;
        $this->flagManager = $flagManager;
        $this->logger = $logger;
    }

    /**
     * Continues the current scan cycle for up to $budgetSeconds. Used by cron and the admin "Scan now" button.
     *
     * @return array{rows: int, findings: int, complete: bool}
     */
    public function runIncremental(int $budgetSeconds, string $detectedBy): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $cursor = $this->flagManager->getFlagData(self::FLAG_CURSOR);
        if (!is_array($cursor) || !isset($cursor['cycle_started'], $cursor['source'], $cursor['last_id'])) {
            $cursor = ['cycle_started' => $now, 'source' => 0, 'last_id' => 0];
        }
        $stats = ['rows' => 0, 'findings' => 0, 'complete' => false];
        $deadline = microtime(true) + max(1, $budgetSeconds);
        $sink = function (array $findings) use ($detectedBy, &$stats): void {
            $stats['findings'] += count($findings);
            $this->findingResource->saveFindings($findings, $detectedBy, gmdate('Y-m-d H:i:s'));
        };
        $complete = $this->walk($cursor, $deadline, $sink, $stats['rows']);
        if ($complete) {
            $this->findingResource->markMissing((string)$cursor['cycle_started'], $this->enabledSources());
            $this->flagManager->saveFlag(self::FLAG_LAST_FULL, gmdate('Y-m-d H:i:s'));
            $this->flagManager->deleteFlag(self::FLAG_CURSOR);
        } else {
            $this->flagManager->saveFlag(self::FLAG_CURSOR, $cursor);
        }
        $stats['complete'] = $complete;
        return $stats;
    }

    /**
     * Runs a complete cycle with no time limit (CLI). With $dryRun nothing is written.
     *
     * @return array<int, array<string, mixed>> every finding of this run
     */
    public function runFull(bool $dryRun, string $detectedBy): array
    {
        $cycleStarted = gmdate('Y-m-d H:i:s');
        $cursor = ['cycle_started' => $cycleStarted, 'source' => 0, 'last_id' => 0];
        $all = [];
        $rows = 0;
        $sink = function (array $findings) use ($dryRun, $detectedBy, &$all): void {
            foreach ($findings as $finding) {
                $all[] = $finding;
            }
            if (!$dryRun) {
                $this->findingResource->saveFindings($findings, $detectedBy, gmdate('Y-m-d H:i:s'));
            }
        };
        $this->walk($cursor, null, $sink, $rows);
        if (!$dryRun) {
            $this->findingResource->markMissing($cycleStarted, $this->enabledSources());
            $this->flagManager->saveFlag(self::FLAG_LAST_FULL, gmdate('Y-m-d H:i:s'));
        }
        return $all;
    }

    public function getLastFullScan(): ?string
    {
        $value = $this->flagManager->getFlagData(self::FLAG_LAST_FULL);
        return is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * Builds finding rows for one value. Shared with the save-time check.
     *
     * @return array<int, array<string, mixed>>
     */
    public function buildFindings(
        string $sourceType,
        string $sourceId,
        string $label,
        string $field,
        string $text,
        string $kind
    ): array {
        $result = [];
        foreach ($this->detector->detect($text, $kind, $this->getHosts()) as $hit) {
            $result[] = $this->toFinding($sourceType, $sourceId, $label, $field, $hit);
        }
        return $result;
    }

    /**
     * @return string[]
     */
    public function enabledSources(): array
    {
        $sources = [self::SOURCE_BLOCK, self::SOURCE_PAGE];
        if ($this->config->getConfigPathPatterns()) {
            $sources[] = self::SOURCE_CONFIG;
        }
        if ($this->config->isLayoutScanEnabled()) {
            $sources[] = self::SOURCE_LAYOUT;
        }
        if ($this->config->isTriggerScanEnabled()) {
            $sources[] = self::SOURCE_TRIGGER;
        }
        return $sources;
    }

    /**
     * @param array<string, mixed> $cursor changed in place
     * @return bool true when every source was walked to the end
     */
    private function walk(array &$cursor, ?float $deadline, callable $sink, int &$rowCount): bool
    {
        $enabled = $this->enabledSources();
        $batchSize = $this->config->getBatchSize();
        $total = count(self::ORDER);
        while ((int)$cursor['source'] < $total) {
            $source = self::ORDER[(int)$cursor['source']];
            if (!in_array($source, $enabled, true)) {
                $this->nextSource($cursor);
                continue;
            }
            if ($source === self::SOURCE_TRIGGER) {
                $sink($this->scanTriggers());
                $this->nextSource($cursor);
                continue;
            }
            try {
                $rows = $this->fetchBatch($source, (int)$cursor['last_id'], $batchSize);
            } catch (\Throwable $e) {
                $this->logger->warning('Could not read ' . $source . ': ' . $e->getMessage());
                $rows = [];
            }
            foreach ($rows as $row) {
                $sink($this->findingsForRow($source, $row));
                $cursor['last_id'] = (int)$row['id'];
                $rowCount++;
            }
            if (count($rows) < $batchSize) {
                $this->nextSource($cursor);
            }
            if ($deadline !== null && microtime(true) >= $deadline) {
                return (int)$cursor['source'] >= $total;
            }
        }
        return true;
    }

    /**
     * @param array<string, mixed> $cursor
     */
    private function nextSource(array &$cursor): void
    {
        $cursor['source'] = (int)$cursor['source'] + 1;
        $cursor['last_id'] = 0;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function fetchBatch(string $source, int $lastId, int $batchSize): array
    {
        $connection = $this->resource->getConnection();
        switch ($source) {
            case self::SOURCE_BLOCK:
                $select = $connection->select()
                    ->from($this->resource->getTableName('cms_block'), ['id' => 'block_id', 'identifier', 'content'])
                    ->where('block_id > ?', $lastId)
                    ->order('block_id ASC');
                break;
            case self::SOURCE_PAGE:
                $select = $connection->select()
                    ->from(
                        $this->resource->getTableName('cms_page'),
                        ['id' => 'page_id', 'identifier', 'content', 'layout_update_xml', 'custom_layout_update_xml']
                    )
                    ->where('page_id > ?', $lastId)
                    ->order('page_id ASC');
                break;
            case self::SOURCE_CONFIG:
                $select = $connection->select()
                    ->from(
                        $this->resource->getTableName('core_config_data'),
                        ['id' => 'config_id', 'scope', 'scope_id', 'path', 'value']
                    )
                    ->where('config_id > ?', $lastId)
                    ->where('value IS NOT NULL')
                    ->where('value <> ?', '')
                    ->order('config_id ASC');
                $likes = [];
                foreach ($this->config->getConfigPathPatterns() as $pattern) {
                    $likes[] = $connection->quoteInto('path LIKE ?', $pattern);
                }
                $select->where(implode(' OR ', $likes));
                break;
            case self::SOURCE_LAYOUT:
                $select = $connection->select()
                    ->from($this->resource->getTableName('layout_update'), ['id' => 'layout_update_id', 'handle', 'xml'])
                    ->where('layout_update_id > ?', $lastId)
                    ->order('layout_update_id ASC');
                break;
            default:
                return [];
        }
        $select->limit($batchSize);
        return $connection->fetchAll($select);
    }

    /**
     * @param array<string, mixed> $row
     * @return array<int, array<string, mixed>>
     */
    private function findingsForRow(string $source, array $row): array
    {
        $id = (string)$row['id'];
        switch ($source) {
            case self::SOURCE_BLOCK:
                return $this->buildFindings(
                    $source,
                    $id,
                    (string)$row['identifier'],
                    'content',
                    (string)$row['content'],
                    Detector::KIND_HTML
                );
            case self::SOURCE_PAGE:
                $label = (string)$row['identifier'];
                return array_merge(
                    $this->buildFindings($source, $id, $label, 'content', (string)$row['content'], Detector::KIND_HTML),
                    $this->buildFindings(
                        $source,
                        $id,
                        $label,
                        'layout_update_xml',
                        (string)$row['layout_update_xml'],
                        Detector::KIND_LAYOUT
                    ),
                    $this->buildFindings(
                        $source,
                        $id,
                        $label,
                        'custom_layout_update_xml',
                        (string)$row['custom_layout_update_xml'],
                        Detector::KIND_LAYOUT
                    )
                );
            case self::SOURCE_CONFIG:
                return $this->buildFindings(
                    $source,
                    $id,
                    self::configLabel((string)$row['path'], (string)$row['scope'], (string)$row['scope_id']),
                    'value',
                    (string)$row['value'],
                    Detector::KIND_HTML
                );
            case self::SOURCE_LAYOUT:
                return $this->buildFindings(
                    $source,
                    $id,
                    (string)$row['handle'],
                    'xml',
                    (string)$row['xml'],
                    Detector::KIND_LAYOUT
                );
        }
        return [];
    }

    /**
     * Same query core uses in Magento\Framework\Mview\TriggerCleaner.
     *
     * @return array<int, array<string, mixed>>
     */
    private function scanTriggers(): array
    {
        $result = [];
        try {
            $connection = $this->resource->getConnection();
            $rows = $connection->fetchAll(
                $connection->select()
                    ->from(
                        ['information_schema.TRIGGERS'],
                        ['TRIGGER_NAME', 'EVENT_OBJECT_TABLE', 'ACTION_TIMING', 'EVENT_MANIPULATION', 'ACTION_STATEMENT']
                    )
                    ->where('TRIGGER_SCHEMA = ?', $this->resource->getSchemaName(ResourceConnection::DEFAULT_CONNECTION))
            );
        } catch (\Throwable $e) {
            $this->logger->warning('Could not read information_schema.TRIGGERS: ' . $e->getMessage());
            return [];
        }
        foreach ($rows as $row) {
            $name = (string)$row['TRIGGER_NAME'];
            $label = $row['EVENT_OBJECT_TABLE'] . ' ' . $row['ACTION_TIMING'] . ' ' . $row['EVENT_MANIPULATION'];
            foreach ($this->detector->detectTrigger($name, (string)$row['ACTION_STATEMENT']) as $hit) {
                $result[] = $this->toFinding(self::SOURCE_TRIGGER, $name, $label, 'action_statement', $hit);
            }
        }
        return $result;
    }

    public static function configLabel(string $path, string $scope, string $scopeId): string
    {
        return $path . ' (' . $scope . ' ' . $scopeId . ')';
    }

    /**
     * @param array<string, mixed> $hit
     * @return array<string, mixed>
     */
    private function toFinding(string $sourceType, string $sourceId, string $label, string $field, array $hit): array
    {
        return [
            'fingerprint' => hash(
                'sha256',
                implode('|', [$sourceType, $sourceId, $field, $hit['rule'], $hit['match']])
            ),
            'source_type' => $sourceType,
            'source_id' => $sourceId,
            'source_label' => $label,
            'field' => $field,
            'rule_code' => (string)$hit['rule'],
            'severity' => (int)$hit['severity'],
            'domain' => $hit['domain'],
            'snippet' => (string)$hit['match'],
        ];
    }

    /**
     * @return string[]
     */
    private function getHosts(): array
    {
        if ($this->hosts === null) {
            $this->hosts = $this->allowList->getHosts();
        }
        return $this->hosts;
    }
}
