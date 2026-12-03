<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Controller\Adminhtml\Findings;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Mconnect\CmsScriptWatch\Model\ResourceModel\Finding as FindingResource;

/**
 * Marks one or more findings as reviewed. POST with form key, confirmed in the browser first.
 */
class Review extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Mconnect_CmsScriptWatch::manage';

    /** @var FindingResource */
    private $findingResource;

    public function __construct(Context $context, FindingResource $findingResource)
    {
        parent::__construct($context);
        $this->findingResource = $findingResource;
    }

    public function execute(): ResultInterface
    {
        $redirect = $this->resultRedirectFactory->create()->setPath('*/*/index');
        if (!$this->_formKeyValidator->validate($this->getRequest())) {
            $this->messageManager->addErrorMessage(__('Invalid form key. Reload the page and try again.'));
            return $redirect;
        }
        $ids = $this->getRequest()->getParam('ids', []);
        $ids = is_array($ids) ? $ids : [$ids];
        $user = $this->_auth->getUser();
        $count = $this->findingResource->markReviewed(
            array_map('intval', $ids),
            $user ? (string)$user->getUserName() : 'admin',
            gmdate('Y-m-d H:i:s')
        );
        if ($count > 0) {
            $this->messageManager->addSuccessMessage(__('%1 finding(s) marked as reviewed.', $count));
        } else {
            $this->messageManager->addNoticeMessage(__('No New findings were selected.'));
        }
        return $redirect;
    }
}
