<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Controller\Adminhtml\Findings;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Mconnect\CmsScriptWatch\Model\Scanner;

/**
 * Runs the scan for up to 20 seconds. If it does not finish, the hourly cron continues it.
 */
class Scan extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Mconnect_CmsScriptWatch::manage';
    private const BUDGET_SECONDS = 20;

    /** @var Scanner */
    private $scanner;

    public function __construct(Context $context, Scanner $scanner)
    {
        parent::__construct($context);
        $this->scanner = $scanner;
    }

    public function execute(): ResultInterface
    {
        $redirect = $this->resultRedirectFactory->create()->setPath('*/*/index');
        if (!$this->_formKeyValidator->validate($this->getRequest())) {
            $this->messageManager->addErrorMessage(__('Invalid form key. Reload the page and try again.'));
            return $redirect;
        }
        try {
            $stats = $this->scanner->runIncremental(self::BUDGET_SECONDS, 'admin');
            if ($stats['complete']) {
                $this->messageManager->addSuccessMessage(
                    __('Scan finished. %1 rows checked, %2 matches recorded.', $stats['rows'], $stats['findings'])
                );
            } else {
                $this->messageManager->addNoticeMessage(
                    __('Scan stopped after %1 seconds (%2 rows checked). The hourly cron job continues where it stopped.', self::BUDGET_SECONDS, $stats['rows'])
                );
            }
        } catch (\Throwable $e) {
            $this->messageManager->addErrorMessage(__('Scan failed: %1', $e->getMessage()));
        }
        return $redirect;
    }
}
