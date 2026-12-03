<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Controller\Adminhtml\Findings;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\Controller\ResultFactory;
use Magento\Framework\Controller\ResultInterface;

class Index extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'Mconnect_CmsScriptWatch::findings';

    public function execute(): ResultInterface
    {
        /** @var \Magento\Backend\Model\View\Result\Page $resultPage */
        $resultPage = $this->resultFactory->create(ResultFactory::TYPE_PAGE);
        $resultPage->setActiveMenu('Mconnect_CmsScriptWatch::findings');
        $resultPage->getConfig()->getTitle()->prepend(__('Script Watch'));
        return $resultPage;
    }
}
