<?php
/**
 * Exception raised when submission processing cannot complete.
 *
 * @package WpDsgvoForm
 */

declare(strict_types=1);

namespace WpDsgvoForm\Submission;

defined( 'ABSPATH' ) || exit;

/**
 * Processing-specific runtime failure.
 */
class SubmissionProcessingException extends \RuntimeException {}
