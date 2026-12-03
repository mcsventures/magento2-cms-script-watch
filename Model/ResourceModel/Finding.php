<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Model\ResourceModel;

use Magento\Framework\DB\Sql\Expression;
use Magento\Framework\Model\ResourceModel\Db\AbstractDb;

/**
 * All dates in mconnect_cms_script_finding are UTC ("Y-m-d H:i:s").
 */
class Finding extends AbstractDb
{
    public const TABLE = 'mconnect_cms_script_finding';
    public const STATUS_NEW = 0;
    public const STATUS_REVIEWED = 1;

    protected function _construct()
    {
        $this->_init(self::TABLE, 'finding_id');
    }

    /**
     * Inserts new findings and refreshes known ones. A finding that was gone and is seen
     * again goes back to New and will be emailed again.
     *
     * @param array<int, array<string, mixed>> $rows
     * @return int affected rows as reported by MySQL
     */
    public function saveFindings(array $rows, string $detectedBy, string $nowUtc): int
    {
        if (!$rows) {
            return 0;
        }
        $data = [];
        foreach ($rows as $row) {
            $data[(string)$row['fingerprint']] = [
                'fingerprint' => (string)$row['fingerprint'],
                'source_type' => (string)$row['source_type'],
                'source_id' => mb_strcut((string)$row['source_id'], 0, 255, 'UTF-8'),
                'source_label' => mb_strcut((string)$row['source_label'], 0, 255, 'UTF-8'),
                'field' => (string)$row['field'],
                'rule_code' => (string)$row['rule_code'],
                'severity' => (int)$row['severity'],
                'domain' => $row['domain'] !== null ? mb_strcut((string)$row['domain'], 0, 255, 'UTF-8') : null,
                'snippet' => (string)$row['snippet'],
                'detected_by' => $detectedBy,
                'status' => self::STATUS_NEW,
                'is_present' => 1,
                'first_seen_at' => $nowUtc,
                'last_seen_at' => $nowUtc,
            ];
        }
        // MySQL applies ON DUPLICATE KEY assignments left to right, so status and
        // notified_at must be computed before is_present is set back to 1.
        return (int)$this->getConnection()->insertOnDuplicate(
            $this->getMainTable(),
            array_values($data),
            [
                'status' => new Expression('IF(`is_present` = 0, 0, `status`)'),
                'notified_at' => new Expression('IF(`is_present` = 0, NULL, `notified_at`)'),
                'reviewed_at' => new Expression('IF(`is_present` = 0, NULL, `reviewed_at`)'),
                'reviewed_by' => new Expression('IF(`is_present` = 0, NULL, `reviewed_by`)'),
                'is_present',
                'last_seen_at',
                'source_label',
                'severity',
                'snippet',
            ]
        );
    }

    /**
     * Marks findings of the scanned source types that were not seen since the cycle started.
     *
     * @param string[] $sourceTypes
     */
    public function markMissing(string $cycleStartedUtc, array $sourceTypes): int
    {
        if (!$sourceTypes) {
            return 0;
        }
        return (int)$this->getConnection()->update(
            $this->getMainTable(),
            ['is_present' => 0],
            [
                'is_present = ?' => 1,
                'last_seen_at < ?' => $cycleStartedUtc,
                'source_type IN (?)' => $sourceTypes,
            ]
        );
    }

    /**
     * @param int[] $ids
     */
    public function markReviewed(array $ids, string $reviewedBy, string $nowUtc): int
    {
        $ids = array_values(array_filter(array_map('intval', $ids)));
        if (!$ids) {
            return 0;
        }
        return (int)$this->getConnection()->update(
            $this->getMainTable(),
            ['status' => self::STATUS_REVIEWED, 'reviewed_at' => $nowUtc, 'reviewed_by' => $reviewedBy],
            ['finding_id IN (?)' => $ids, 'status = ?' => self::STATUS_NEW]
        );
    }

    /**
     * Marks all New findings for one external host as reviewed, used after the host is allowlisted.
     */
    public function markDomainReviewed(string $host, string $reviewedBy, string $nowUtc): int
    {
        $connection = $this->getConnection();
        return (int)$connection->update(
            $this->getMainTable(),
            ['status' => self::STATUS_REVIEWED, 'reviewed_at' => $nowUtc, 'reviewed_by' => $reviewedBy],
            [
                'status = ?' => self::STATUS_NEW,
                'rule_code IN (?)' => ['external_script', 'external_iframe', 'base64_hidden_url'],
                $connection->quoteInto('domain = ?', $host) . ' OR '
                . $connection->quoteInto('domain LIKE ?', '%.' . $host),
            ]
        );
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getRow(int $id): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($this->getMainTable())->where('finding_id = ?', $id)
        );
        return $row ?: null;
    }

    /**
     * New, present findings at or above a severity that were not emailed yet.
     *
     * @return array<int, array<string, mixed>>
     */
    public function getUnnotified(int $minSeverity, int $limit): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getMainTable())
                ->where('notified_at IS NULL')
                ->where('status = ?', self::STATUS_NEW)
                ->where('is_present = ?', 1)
                ->where('severity >= ?', $minSeverity)
                ->order(['severity DESC', 'finding_id ASC'])
                ->limit($limit)
        );
    }

    public function countUnnotified(int $minSeverity): int
    {
        $connection = $this->getConnection();
        return (int)$connection->fetchOne(
            $connection->select()
                ->from($this->getMainTable(), ['cnt' => new Expression('COUNT(*)')])
                ->where('notified_at IS NULL')
                ->where('status = ?', self::STATUS_NEW)
                ->where('is_present = ?', 1)
                ->where('severity >= ?', $minSeverity)
        );
    }

    /**
     * @param int[] $ids
     */
    public function markNotified(array $ids, string $nowUtc): void
    {
        if ($ids) {
            $this->getConnection()->update(
                $this->getMainTable(),
                ['notified_at' => $nowUtc],
                ['finding_id IN (?)' => array_map('intval', $ids)]
            );
        }
    }

    /**
     * Counts New findings that are still present, per severity.
     *
     * @return array<int, int>
     */
    public function countOpenBySeverity(): array
    {
        $connection = $this->getConnection();
        $rows = $connection->fetchPairs(
            $connection->select()
                ->from($this->getMainTable(), ['severity', 'cnt' => new Expression('COUNT(*)')])
                ->where('status = ?', self::STATUS_NEW)
                ->where('is_present = ?', 1)
                ->group('severity')
        );
        $result = [1 => 0, 2 => 0, 3 => 0];
        foreach ($rows as $severity => $count) {
            $result[(int)$severity] = (int)$count;
        }
        return $result;
    }

    /**
     * Deletes reviewed or no longer present findings last seen before the cutoff, in batches.
     */
    public function purge(string $beforeUtc, int $batchSize = 1000, int $maxBatches = 500): int
    {
        $connection = $this->getConnection();
        $table = $this->getMainTable();
        $deleted = 0;
        for ($i = 0; $i < $maxBatches; $i++) {
            $ids = $connection->fetchCol(
                $connection->select()
                    ->from($table, ['finding_id'])
                    ->where('last_seen_at < ?', $beforeUtc)
                    ->where('status = ' . self::STATUS_REVIEWED . ' OR is_present = 0')
                    ->order('finding_id ASC')
                    ->limit($batchSize)
            );
            if (!$ids) {
                break;
            }
            $deleted += (int)$connection->delete($table, ['finding_id IN (?)' => $ids]);
            if (count($ids) < $batchSize) {
                break;
            }
        }
        return $deleted;
    }
}
