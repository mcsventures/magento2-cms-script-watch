<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Model;

use Magento\Backend\App\Area\FrontNameResolver;
use Magento\Framework\Mail\Template\TransportBuilder;
use Magento\Store\Model\Store;
use Mconnect\CmsScriptWatch\Model\Config\Source\Severity;
use Mconnect\CmsScriptWatch\Model\ResourceModel\Finding as FindingResource;
use Psr\Log\LoggerInterface;

class AlertSender
{
    public const TEMPLATE = 'mconnect_cmsscriptwatch_findings';
    public const MAX_PER_EMAIL = 50;

    /** @var TransportBuilder */
    private $transportBuilder;

    /** @var Config */
    private $config;

    /** @var FindingResource */
    private $findingResource;

    /** @var LoggerInterface */
    private $logger;

    public function __construct(
        TransportBuilder $transportBuilder,
        Config $config,
        FindingResource $findingResource,
        LoggerInterface $logger
    ) {
        $this->transportBuilder = $transportBuilder;
        $this->config = $config;
        $this->findingResource = $findingResource;
        $this->logger = $logger;
    }

    /**
     * Sends one email with up to 50 new findings and marks them as notified.
     *
     * @return int number of findings in the email
     */
    public function sendPending(): int
    {
        if ($this->config->isMailSendingDisabled()) {
            $this->logger->warning('Alert email not sent: Disable Email Communications is set to Yes. Findings stay unsent until mail is switched back on.');
            return 0;
        }
        $minSeverity = $this->config->getMinSeverity();
        $rows = $this->findingResource->getUnnotified($minSeverity, self::MAX_PER_EMAIL);
        if (!$rows) {
            return 0;
        }
        $recipients = $this->config->getRecipients();
        if (!$recipients) {
            $this->logger->warning('No alert recipient configured and no General Contact email set');
            return 0;
        }
        $total = $this->findingResource->countUnnotified($minSeverity);
        $lines = [];
        $ids = [];
        foreach ($rows as $row) {
            $ids[] = (int)$row['finding_id'];
            $lines[] = sprintf(
                '[%s] %s %s #%s (%s), field %s, rule %s%s: %s',
                Severity::label((int)$row['severity']),
                $row['source_type'],
                $row['source_label'],
                $row['source_id'],
                $row['detected_by'],
                $row['field'],
                $row['rule_code'],
                $row['domain'] ? ', domain ' . $row['domain'] : '',
                mb_strcut((string)$row['snippet'], 0, 200, 'UTF-8')
            );
        }
        try {
            $this->transportBuilder
                ->setTemplateIdentifier(self::TEMPLATE)
                ->setTemplateOptions([
                    'area' => FrontNameResolver::AREA_CODE,
                    'store' => Store::DEFAULT_STORE_ID,
                ])
                ->setTemplateVars([
                    'count' => (string)count($rows),
                    'total' => (string)$total,
                    'lines' => implode("\n\n", $lines),
                ])
                ->setFromByScope($this->config->getSenderIdentity(), Store::DEFAULT_STORE_ID);
            foreach ($recipients as $email) {
                $this->transportBuilder->addTo($email);
            }
            $this->transportBuilder->getTransport()->sendMessage();
        } catch (\Throwable $e) {
            $this->logger->error('Alert email failed: ' . $e->getMessage());
            return 0;
        }
        $this->findingResource->markNotified($ids, gmdate('Y-m-d H:i:s'));
        $this->logger->info('Alert email sent', ['findings' => count($ids), 'to' => implode(',', $recipients)]);
        return count($ids);
    }
}
