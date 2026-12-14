<?php
/**
 * Exception raised when a required audit event cannot be recorded.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Audit;

defined( 'ABSPATH' ) || exit;

class AuditException extends \RuntimeException {}
