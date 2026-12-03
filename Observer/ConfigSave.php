<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Observer;

use Magento\Framework\App\Config\Value;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Mconnect\CmsScriptWatch\Model\Config;
use Mconnect\CmsScriptWatch\Model\Detector;
use Mconnect\CmsScriptWatch\Model\SaveWatcher;
use Mconnect\CmsScriptWatch\Model\Scanner;

/**
 * Event config_data_save_after (Magento\Framework\App\Config\Value, _eventPrefix "config_data").
 * Design configuration saves (Content > Design > Configuration) go through the same value models.
 */
class ConfigSave implements ObserverInterface
{
    /** @var SaveWatcher */
    private $saveWatcher;

    /** @var Config */
    private $config;

    public function __construct(SaveWatcher $saveWatcher, Config $config)
    {
        $this->saveWatcher = $saveWatcher;
        $this->config = $config;
    }

    public function execute(Observer $observer)
    {
        $value = $observer->getEvent()->getData('data_object');
        if (!$value instanceof Value || !$this->saveWatcher->isActive()) {
            return;
        }
        $text = $value->getValue();
        if (!is_string($text) || $text === '' || !$value->isValueChanged()) {
            return;
        }
        $path = (string)$value->getData('path');
        if (!$this->config->isWatchedConfigPath($path)) {
            return;
        }
        $this->saveWatcher->check(
            Scanner::SOURCE_CONFIG,
            (string)$value->getId(),
            Scanner::configLabel($path, (string)$value->getData('scope'), (string)$value->getData('scope_id')),
            ['value' => [$text, Detector::KIND_HTML]]
        );
    }
}
