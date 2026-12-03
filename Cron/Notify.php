<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Cron;

use Mconnect\CmsScriptWatch\Model\AlertSender;
use Mconnect\CmsScriptWatch\Model\Config;

class Notify
{
    /** @var Config */
    private $config;

    /** @var AlertSender */
    private $alertSender;

    public function __construct(Config $config, AlertSender $alertSender)
    {
        $this->config = $config;
        $this->alertSender = $alertSender;
    }

    public function execute(): void
    {
        if ($this->config->isAlertEnabled()) {
            $this->alertSender->sendPending();
        }
    }
}
