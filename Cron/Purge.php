<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Cron;

use Mconnect\CmsScriptWatch\Model\Config;
use Mconnect\CmsScriptWatch\Model\ResourceModel\Finding as FindingResource;
use Psr\Log\LoggerInterface;

class Purge
{
    /** @var Config */
    private $config;

    /** @var FindingResource */
    private $findingResource;

    /** @var LoggerInterface */
    private $logger;

    public function __construct(Config $config, FindingResource $findingResource, LoggerInterface $logger)
    {
        $this->config = $config;
        $this->findingResource = $findingResource;
        $this->logger = $logger;
    }

    public function execute(): void
    {
        if (!$this->config->isEnabled()) {
            return;
        }
        try {
            $beforeUtc = gmdate('Y-m-d H:i:s', time() - $this->config->getRetentionDays() * 86400);
            $deleted = $this->findingResource->purge($beforeUtc);
            if ($deleted > 0) {
                $this->logger->info('Old findings removed', ['rows' => $deleted, 'before_utc' => $beforeUtc]);
            }
        } catch (\Throwable $e) {
            $this->logger->error('Findings cleanup failed: ' . $e->getMessage());
        }
    }
}
