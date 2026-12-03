<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Console\Command;

use Magento\Framework\Console\Cli;
use Mconnect\CmsScriptWatch\Model\Config;
use Mconnect\CmsScriptWatch\Model\Config\Source\Severity;
use Mconnect\CmsScriptWatch\Model\Scanner;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * bin/magento mconnect:scriptwatch:scan [--dry-run] [--format=table|json]
 *
 * Exit code 1 when at least one Medium or High finding exists, 0 otherwise.
 */
class ScanCommand extends Command
{
    private const OPTION_DRY_RUN = 'dry-run';
    private const OPTION_FORMAT = 'format';

    /** @var Scanner */
    private $scanner;

    /** @var Config */
    private $config;

    public function __construct(Scanner $scanner, Config $config, ?string $name = null)
    {
        $this->scanner = $scanner;
        $this->config = $config;
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('mconnect:scriptwatch:scan')
            ->setDescription('Scan CMS blocks, CMS pages, design config, layout updates and DB triggers for injected scripts (read-only).')
            ->addOption(self::OPTION_DRY_RUN, null, InputOption::VALUE_NONE, 'Print findings without saving them')
            ->addOption(self::OPTION_FORMAT, null, InputOption::VALUE_REQUIRED, 'Output format: table or json', 'table');
        parent::configure();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $format = strtolower((string)$input->getOption(self::OPTION_FORMAT));
        if (!in_array($format, ['table', 'json'], true)) {
            $output->writeln('<error>Unknown format "' . $format . '". Use table or json.</error>');
            return Cli::RETURN_FAILURE;
        }
        $dryRun = (bool)$input->getOption(self::OPTION_DRY_RUN);

        $started = microtime(true);
        $findings = $this->scanner->runFull($dryRun, 'cli');
        $seconds = round(microtime(true) - $started, 2);
        usort($findings, function (array $a, array $b): int {
            return $b['severity'] <=> $a['severity'];
        });

        $counts = [Severity::HIGH => 0, Severity::MEDIUM => 0, Severity::LOW => 0];
        foreach ($findings as $finding) {
            $counts[(int)$finding['severity']]++;
        }

        if ($format === 'json') {
            $output->writeln((string)json_encode(
                [
                    'saved' => !$dryRun,
                    'seconds' => $seconds,
                    'summary' => ['high' => $counts[3], 'medium' => $counts[2], 'low' => $counts[1]],
                    'findings' => $findings,
                ],
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
            ));
        } else {
            if (!$this->config->isEnabled()) {
                $output->writeln('<comment>The module is disabled in settings. This manual scan still runs; cron scans, save checks and emails are off.</comment>');
            }
            $table = new Table($output);
            $table->setHeaders(['Severity', 'Source', 'ID', 'Label', 'Field', 'Rule', 'Domain', 'Snippet']);
            foreach ($findings as $finding) {
                $table->addRow([
                    Severity::label((int)$finding['severity']),
                    $finding['source_type'],
                    wordwrap((string)$finding['source_id'], 30, "\n", true),
                    wordwrap((string)$finding['source_label'], 30, "\n", true),
                    $finding['field'],
                    $finding['rule_code'],
                    (string)$finding['domain'],
                    wordwrap(mb_strcut((string)$finding['snippet'], 0, 160, 'UTF-8'), 60, "\n", true),
                ]);
            }
            $table->render();
            $output->writeln(sprintf(
                'High: %d  Medium: %d  Low: %d  (%s s, %s)',
                $counts[3],
                $counts[2],
                $counts[1],
                $seconds,
                $dryRun ? 'dry run, nothing saved' : 'saved to Content > Elements > Script Watch'
            ));
        }

        return ($counts[3] + $counts[2]) > 0 ? Cli::RETURN_FAILURE : Cli::RETURN_SUCCESS;
    }
}
