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
 * Event cms_page_save_after (Magento\Cms\Model\Page, _eventPrefix "cms_page").
 */
class CmsPageSave implements ObserverInterface
{
    /** @var SaveWatcher */
    private $saveWatcher;

    public function __construct(SaveWatcher $saveWatcher)
    {
        $this->saveWatcher = $saveWatcher;
    }

    public function execute(Observer $observer)
    {
        $page = $observer->getEvent()->getData('data_object');
        if (!$page instanceof AbstractModel || !$this->saveWatcher->isActive()) {
            return;
        }
        $this->saveWatcher->check(
            Scanner::SOURCE_PAGE,
            (string)$page->getId(),
            (string)$page->getData('identifier'),
            [
                'content' => [(string)$page->getData('content'), Detector::KIND_HTML],
                'layout_update_xml' => [(string)$page->getData('layout_update_xml'), Detector::KIND_LAYOUT],
                'custom_layout_update_xml' => [(string)$page->getData('custom_layout_update_xml'), Detector::KIND_LAYOUT],
            ]
        );
    }
}
