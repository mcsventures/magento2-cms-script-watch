<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Cron;

use Mconnect\CmsScriptWatch\Model\Config;
use Mconnect\CmsScriptWatch\Model\Scanner;
use Psr\Log\LoggerInterface;

class Scan
{
    /** @var Config */
    private $config;

    /** @var Scanner */
    private $scanner;

    /** @var LoggerInterface */
    private $logger;

    public function __construct(Config $config, Scanner $scanner, LoggerInterface $logger)
    {
        $this->config = $config;
        $this->scanner = $scanner;
        $this->logger = $logger;
    }

    public function execute(): void
    {
        if (!$this->config->isScanEnabled()) {
            return;
        }
        try {
            $stats = $this->scanner->runIncremental($this->config->getTimeBudget(), 'scan');
            $this->logger->info('Scan run finished', $stats);
        } catch (\Throwable $e) {
            $this->logger->error('Scan failed: ' . $e->getMessage());
        }
    }
}
