<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\Framework\Model\AbstractModel;
use Mconnect\CmsScriptWatch\Model\Detector;
use Mconnect\CmsScriptWatch\Model\SaveWatcher;
use Mconnect\CmsScriptWatch\Model\Scanner;

/**
 * Event cms_block_save_after (Magento\Cms\Model\Block, _eventPrefix "cms_block").
 */
class CmsBlockSave implements ObserverInterface
{
    /** @var SaveWatcher */
    private $saveWatcher;

    public function __construct(SaveWatcher $saveWatcher)
    {
        $this->saveWatcher = $saveWatcher;
    }

    public function execute(Observer $observer)
    {
        $block = $observer->getEvent()->getData('data_object');
        if (!$block instanceof AbstractModel || !$this->saveWatcher->isActive()) {
            return;
        }
        $this->saveWatcher->check(
            Scanner::SOURCE_BLOCK,
            (string)$block->getId(),
            (string)$block->getData('identifier'),
            ['content' => [(string)$block->getData('content'), Detector::KIND_HTML]]
        );
    }
}
