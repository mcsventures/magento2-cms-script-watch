<?php
declare(strict_types=1);

namespace Mconnect\CmsScriptWatch\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

class Severity implements OptionSourceInterface
{
    public const LOW = 1;
    public const MEDIUM = 2;
    public const HIGH = 3;

    /**
     * @return array<int, array{value: int, label: \Magento\Framework\Phrase}>
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => self::HIGH, 'label' => __('High only')],
            ['value' => self::MEDIUM, 'label' => __('Medium and High')],
            ['value' => self::LOW, 'label' => __('All, including Low')],
        ];
    }

    public static function label(int $severity): string
    {
        if ($severity >= self::HIGH) {
            return 'High';
        }
        return $severity === self::MEDIUM ? 'Medium' : 'Low';
    }
}
