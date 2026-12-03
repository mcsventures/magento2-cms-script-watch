<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Controller\Adminhtml\Findings;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\Storage\WriterInterface;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Mconnect\CmsScriptWatch\Model\Config;
use Mconnect\CmsScriptWatch\Model\ResourceModel\Finding as FindingResource;

/**
 * Adds the domain of a finding to the allowlist setting and marks matching findings as reviewed.
 * Changes only this module's own setting. POST with form key, confirmed in the browser first.
 */
class Allowlist extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Mconnect_CmsScriptWatch::manage';

    /** @var FindingResource */
    private $findingResource;

    /** @var Config */
    private $config;

    /** @var WriterInterface */
    private $configWriter;

    /** @var TypeListInterface */
    private $cacheTypeList;

    public function __construct(
        Context $context,
        FindingResource $findingResource,
        Config $config,
        WriterInterface $configWriter,
        TypeListInterface $cacheTypeList
    ) {
        parent::__construct($context);
        $this->findingResource = $findingResource;
        $this->config = $config;
        $this->configWriter = $configWriter;
        $this->cacheTypeList = $cacheTypeList;
    }

    public function execute(): ResultInterface
    {
        $redirect = $this->resultRedirectFactory->create()->setPath('*/*/index');
        if (!$this->_formKeyValidator->validate($this->getRequest())) {
            $this->messageManager->addErrorMessage(__('Invalid form key. Reload the page and try again.'));
            return $redirect;
        }
        $row = $this->findingResource->getRow((int)$this->getRequest()->getParam('id'));
        $host = $row ? $this->config->normalizeHost((string)$row['domain']) : '';
        if ($host === '') {
            $this->messageManager->addErrorMessage(__('This finding has no domain to allowlist.'));
            return $redirect;
        }
        if (!in_array($host, $this->config->getAllowedDomains(), true)) {
            $current = trim($this->config->getAllowedDomainsRaw());
            $this->configWriter->save(Config::PATH_ALLOWED_DOMAINS, $current === '' ? $host : $current . ', ' . $host);
            $this->cacheTypeList->cleanType('config');
        }
        $user = $this->_auth->getUser();
        $count = $this->findingResource->markDomainReviewed(
            $host,
            $user ? (string)$user->getUserName() : 'admin',
            gmdate('Y-m-d H:i:s')
        );
        $this->messageManager->addSuccessMessage(
            __('%1 is now allowed. %2 finding(s) for this domain marked as reviewed.', $host, $count)
        );
        return $redirect;
    }
}
