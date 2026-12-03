<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Model;

use Mconnect\CmsScriptWatch\Model\ResourceModel\Finding as FindingResource;
use Psr\Log\LoggerInterface;

/**
 * Checks values right after they are saved. Never throws, so a save is never blocked.
 */
class SaveWatcher
{
    public const DETECTED_BY = 'save';

    /** @var Config */
    private $config;

    /** @var Scanner */
    private $scanner;

    /** @var FindingResource */
    private $findingResource;

    /** @var LoggerInterface */
    private $logger;

    public function __construct(
        Config $config,
        Scanner $scanner,
        FindingResource $findingResource,
        LoggerInterface $logger
    ) {
        $this->config = $config;
        $this->scanner = $scanner;
        $this->findingResource = $findingResource;
        $this->logger = $logger;
    }

    public function isActive(): bool
    {
        try {
            return $this->config->isSaveWatchEnabled();
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * @param string $sourceType
     * @param string $sourceId
     * @param string $label
     * @param array<string, array{0: string, 1: string}> $fields field => [text, Detector::KIND_*]
     */
    public function check(string $sourceType, string $sourceId, string $label, array $fields): void
    {
        if ($sourceId === '' || !$this->isActive()) {
            return;
        }
        try {
            $findings = [];
            foreach ($fields as $field => $value) {
                if ($value[0] === '') {
                    continue;
                }
                foreach ($this->scanner->buildFindings($sourceType, $sourceId, $label, $field, $value[0], $value[1]) as $f) {
                    $findings[] = $f;
                }
            }
            if ($findings) {
                $this->findingResource->saveFindings($findings, self::DETECTED_BY, gmdate('Y-m-d H:i:s'));
            }
        } catch (\Throwable $e) {
            $this->logger->error('Save check failed for ' . $sourceType . ' ' . $sourceId . ': ' . $e->getMessage());
        }
    }
}
