<?php
declare(strict_types=1);

namespace WpDsgvoForm\Encryption;

defined( 'ABSPATH' ) || exit;

/**
 * Manages encryption keys for the DSGVO Form plugin.
 *
 * Handles KEK (Key Encryption Key) access from wp-config.php,
 * DEK (Data Encryption Key) generation and envelope encryption,
 * and HMAC key derivation for email lookup hashes.
 *
 * Security requirements: SEC-ENC-01 through SEC-ENC-15.
 */
class KeyManager {

	/**
	 * Name of the wp-config.php constant holding the base64-encoded KEK.
	 */
	private const KEK_CONSTANT = 'DSGVO_FORM_ENCRYPTION_KEY';

	/**
	 * Context string for HMAC key derivation (SEC-ENC-14).
	 */
	private const HMAC_CONTEXT = 'dsgvo_form_lookup_hash_key';

	/**
	 * Purpose-specific context for public submission rate-limit identifiers.
	 */
	private const RATE_LIMIT_HMAC_CONTEXT = 'dsgvo_form_submission_rate_limit_key';

	/**
	 * Purpose-separated context for authenticated crypto-version headers.
	 */
	private const CRYPTO_HEADER_HMAC_CONTEXT = 'dsgvo_form_crypto_header_mac_key_v1';

	private const CIPHER_METHOD = 'aes-256-gcm';
	private const IV_LENGTH     = 12;
	private const KEY_LENGTH    = 32;
	private const TAG_LENGTH    = 16;

	/**
	 * Checks whether the KEK (Master Key) is configured and available.
	 *
	 * @return bool True if the KEK constant is defined and non-empty.
	 */
	public function is_kek_available(): bool {
		if ( ! defined( self::KEK_CONSTANT ) ) {
			return false;
		}

		$value = constant( self::KEK_CONSTANT );

		return is_string( $value ) && '' !== $value;
	}

	/**
	 * Returns the decoded KEK (Key Encryption Key) from wp-config.php.
	 *
	 * The KEK must be a base64-encoded 256-bit (32 byte) key stored as
	 * the DSGVO_FORM_ENCRYPTION_KEY constant. (SEC-ENC-01, SEC-ENC-03)
	 *
	 * @return string Raw 32-byte KEK.
	 * @throws \RuntimeException If KEK is not configured or invalid.
	 */
	public function get_kek(): string {
		if ( ! $this->is_kek_available() ) {
			throw new \RuntimeException(
				esc_html( self::KEK_CONSTANT ) . ' is not defined in wp-config.php. '
				. 'The encryption system is disabled. (SEC-ENC-04)'
			);
		}

		$kek_base64 = constant( self::KEK_CONSTANT );
		$kek        = base64_decode( $kek_base64, true );

		if ( false === $kek || strlen( $kek ) !== self::KEY_LENGTH ) {
			throw new \RuntimeException(
				esc_html( self::KEK_CONSTANT ) . ' must be a valid base64-encoded 256-bit key '
				. '(32 bytes raw, 44 characters base64). (SEC-ENC-03)'
			);
		}

		return $kek;
	}

	/**
	 * Generates a new random DEK (Data Encryption Key).
	 *
	 * Uses cryptographically secure random bytes. (SEC-ENC-03)
	 *
	 * @return string Raw 32-byte DEK.
	 */
	public function generate_dek(): string {
		return random_bytes( self::KEY_LENGTH );
	}

	/**
	 * Encrypts a DEK with the KEK using AES-256-GCM (Envelope Encryption).
	 *
	 * The authentication tag is appended to the ciphertext before base64 encoding,
	 * matching the dsgvo_forms.encrypted_dek column format.
	 *
	 * @param string $dek Raw 32-byte DEK to encrypt.
	 * @return array{encrypted_dek: string, dek_iv: string} Base64-encoded values for DB storage.
	 * @throws \RuntimeException If encryption fails.
	 */
	public function encrypt_dek( string $dek ): array {
		return $this->encrypt_dek_with_aad( $dek, '' );
	}

	/**
	 * Encrypts a DEK with the KEK and explicit additional authenticated data.
	 *
	 * @param string $dek Raw 32-byte DEK to encrypt.
	 * @param string $aad Additional authenticated data.
	 * @return array{encrypted_dek: string, dek_iv: string} Base64-encoded values.
	 * @throws \RuntimeException If encryption fails.
	 */
	public function encrypt_dek_with_aad( string $dek, string $aad ): array {
		if ( strlen( $dek ) !== self::KEY_LENGTH ) {
			throw new \RuntimeException( 'DEK must be exactly 32 bytes.' );
		}

		$kek = $this->get_kek();
		$iv  = random_bytes( self::IV_LENGTH );
		$tag = '';

		$ciphertext = openssl_encrypt(
			$dek,
			self::CIPHER_METHOD,
			$kek,
			OPENSSL_RAW_DATA,
			$iv,
			$tag,
			$aad,
			self::TAG_LENGTH
		);

		if ( false === $ciphertext ) {
			throw new \RuntimeException( 'DEK encryption failed: ' . esc_html( (string) openssl_error_string() ) );
		}

		return array(
			'encrypted_dek' => base64_encode( $ciphertext . $tag ),
			'dek_iv'        => base64_encode( $iv ),
		);
	}

	/**
	 * Decrypts a DEK using the KEK.
	 *
	 * @param string $encrypted_dek_base64 Base64-encoded ciphertext+tag from dsgvo_forms.encrypted_dek.
	 * @param string $dek_iv_base64        Base64-encoded IV from dsgvo_forms.dek_iv.
	 * @return string Raw 32-byte DEK.
	 * @throws \RuntimeException If decryption fails or data is corrupted.
	 */
	public function decrypt_dek( string $encrypted_dek_base64, string $dek_iv_base64 ): string {
		unset( $encrypted_dek_base64, $dek_iv_base64 );
		throw new \RuntimeException( 'Unbound DEK decryption is disabled; authenticate the owning form header first.' );
	}

	/**
	 * Decrypts a DEK using the KEK and explicit additional authenticated data.
	 *
	 * @param string $encrypted_dek_base64 Base64-encoded ciphertext+tag.
	 * @param string $dek_iv_base64        Base64-encoded IV.
	 * @param string $aad                  Additional authenticated data.
	 * @return string Raw 32-byte DEK.
	 * @throws \RuntimeException If decryption fails or data is corrupted.
	 */
	private function decrypt_dek_with_aad( string $encrypted_dek_base64, string $dek_iv_base64, string $aad ): string {
		$kek = $this->get_kek();

		$encrypted_with_tag = base64_decode( $encrypted_dek_base64, true );
		$iv                 = base64_decode( $dek_iv_base64, true );

		if ( false === $encrypted_with_tag || false === $iv ) {
			throw new \RuntimeException( 'Invalid base64 encoding in DEK data.' );
		}

		if ( strlen( $iv ) !== self::IV_LENGTH ) {
			throw new \RuntimeException( // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
				'Invalid IV length: expected ' . (int) self::IV_LENGTH . ' bytes, '
				. 'got ' . strlen( $iv ) . '.' // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
			);
		}

		$min_length = self::KEY_LENGTH + self::TAG_LENGTH;
		if ( strlen( $encrypted_with_tag ) < $min_length ) {
			throw new \RuntimeException( 'Encrypted DEK data is too short.' );
		}

		$tag        = substr( $encrypted_with_tag, -self::TAG_LENGTH );
		$ciphertext = substr( $encrypted_with_tag, 0, -self::TAG_LENGTH );

		$dek = openssl_decrypt(
			$ciphertext,
			self::CIPHER_METHOD,
			$kek,
			OPENSSL_RAW_DATA,
			$iv,
			$tag,
			$aad
		);

		if ( false === $dek ) {
			throw new \RuntimeException(
				'DEK decryption failed. The master key may be incorrect '
				. 'or the data may have been tampered with.'
			);
		}

		return $dek;
	}

	/**
	 * Encrypts a form DEK using its explicit crypto version and form-ID AAD.
	 *
	 * @param int    $form_id Form primary key.
	 * @param string $dek     Raw 32-byte DEK.
	 * @param int    $version Explicit form crypto_version.
	 * @return array{encrypted_dek: string, dek_iv: string, crypto_mac: string} Base64-encoded authenticated values.
	 */
	public function encrypt_form_dek( int $form_id, string $dek, int $version = CryptoContext::AAD_VERSION ): array {
		if ( CryptoContext::AAD_VERSION !== $version ) {
			throw new \RuntimeException( 'New form DEK wrappers must use crypto version 1.' );
		}

		$wrapped               = $this->encrypt_dek_with_aad( $dek, CryptoContext::form_dek_wrapper( $form_id, $version ) );
		$wrapped['crypto_mac'] = ( new CryptoAuthenticator( $this ) )->form_mac(
			$form_id,
			$version,
			$wrapped['encrypted_dek'],
			$wrapped['dek_iv']
		);

		return $wrapped;
	}

	/**
	 * Decrypts a form DEK using its explicit crypto version and form-ID AAD.
	 *
	 * @param int    $form_id            Form primary key.
	 * @param string $encrypted_dek      Base64-encoded wrapped DEK.
	 * @param string $dek_iv             Base64-encoded IV.
	 * @param int    $version            Explicit form crypto_version.
	 * @return string Raw 32-byte DEK.
	 */
	public function decrypt_form_dek( int $form_id, string $encrypted_dek, string $dek_iv, int $version, string $crypto_mac ): string {
		( new CryptoAuthenticator( $this ) )->verify_form_mac( $form_id, $version, $encrypted_dek, $dek_iv, $crypto_mac );

		return $this->decrypt_dek_with_aad( $encrypted_dek, $dek_iv, CryptoContext::form_dek_wrapper( $form_id, $version ) );
	}

	/**
	 * Derives the HMAC key from the KEK using HMAC-SHA256 with a fixed context.
	 *
	 * Per SEC-ENC-14: The HMAC key MUST be derived from the encryption key,
	 * NOT use the encryption key directly. This prevents key-reuse vulnerabilities.
	 *
	 * @return string Raw 32-byte HMAC key.
	 * @throws \RuntimeException If KEK is not available.
	 */
	public function derive_hmac_key(): string {
		$kek = $this->get_kek();

		return hash_hmac( 'sha256', self::HMAC_CONTEXT, $kek, true );
	}

	/**
	 * Calculates the HMAC-SHA256 lookup hash for an email address.
	 *
	 * Used for DSGVO data subject requests (Art. 15, 17, 20 DSGVO) per SEC-ENC-13.
	 * Allows searching for submissions by email without decrypting all records.
	 *
	 * @param string $email The email address to hash.
	 * @return string Hex-encoded HMAC-SHA256 hash for DB storage.
	 */
	public function calculate_lookup_hash( string $email ): string {
		$hmac_key         = $this->derive_hmac_key();
		$email_normalized = strtolower( trim( $email ) );

		return hash_hmac( 'sha256', $email_normalized, $hmac_key );
	}

	/**
	 * Calculates a purpose-separated HMAC identifier for a form/IP rate limit.
	 *
	 * This deliberately uses a key derived with a context different from the
	 * email lookup HMAC key. The raw IP is only present in memory while deriving
	 * the transient key and is not stored.
	 *
	 * @param int    $form_id Form ID to keep rate limits independent per form.
	 * @param string $ip      Resolved client IP address.
	 * @return string Hex-encoded HMAC-SHA256 identifier.
	 */
	public function calculate_rate_limit_hash( int $form_id, string $ip ): string {
		$rate_limit_key = hash_hmac( 'sha256', self::RATE_LIMIT_HMAC_CONTEXT, $this->get_kek(), true );
		$message        = 'form:' . $form_id . "\0ip:" . $ip;

		return hash_hmac( 'sha256', $message, $rate_limit_key );
	}

	/**
	 * Runs an in-memory AES-GCM round trip without exposing an unbound decrypt API.
	 *
	 * Used by administrative health checks; the temporary wrapper never leaves
	 * this method and is not associated with a persisted row.
	 *
	 * @return bool True when the generated DEK round-trips unchanged.
	 * @throws \RuntimeException If the KEK is unavailable or verification fails.
	 */
	public function self_test(): bool {
		$dek      = $this->generate_dek();
		$verified = '';

		try {
			$wrapped  = $this->encrypt_dek( $dek );
			$verified = $this->decrypt_dek_with_aad( $wrapped['encrypted_dek'], $wrapped['dek_iv'], '' );

			if ( ! hash_equals( $dek, $verified ) ) {
				throw new \RuntimeException( 'Encryption self-test verification failed.' );
			}

			return true;
		} finally {
			if ( function_exists( 'sodium_memzero' ) ) {
				sodium_memzero( $dek );
				if ( '' !== $verified ) {
					sodium_memzero( $verified );
				}
			}
		}
	}

	/**
	 * Derives the dedicated header-authentication key from the configured KEK.
	 *
	 * @return string Raw 32-byte MAC key.
	 */
	public function derive_crypto_header_mac_key(): string {
		return $this->derive_crypto_header_mac_key_from_kek( $this->get_kek() );
	}

	/**
	 * Derives the dedicated header-authentication key from an explicit KEK.
	 *
	 * Used by KEK rotation while the new key is not yet configured in wp-config.php.
	 *
	 * @param string $kek Raw 32-byte KEK.
	 * @return string Raw 32-byte MAC key.
	 * @throws \RuntimeException If the KEK is invalid.
	 */
	public function derive_crypto_header_mac_key_from_kek( string $kek ): string {
		if ( strlen( $kek ) !== self::KEY_LENGTH ) {
			throw new \RuntimeException( 'KEK must be exactly 32 bytes.' );
		}

		return hash_hmac( 'sha256', self::CRYPTO_HEADER_HMAC_CONTEXT, $kek, true );
	}

	/**
	 * Decrypts a DEK using an explicit KEK (for key rotation).
	 *
	 * Unlike decrypt_dek(), this accepts the KEK directly instead of
	 * reading from the DSGVO_FORM_ENCRYPTION_KEY constant.
	 *
	 * @param string $kek                  Raw 32-byte KEK.
	 * @param string $encrypted_dek_base64 Base64-encoded ciphertext+tag from dsgvo_forms.encrypted_dek.
	 * @param string $dek_iv_base64        Base64-encoded IV from dsgvo_forms.dek_iv.
	 * @return string Raw 32-byte DEK.
	 * @throws \RuntimeException If decryption fails or data is corrupted.
	 *
	 * @security-critical SEC-SOLL-02 — KEK rotation support
	 */
	public function decrypt_dek_with_kek( string $kek, string $encrypted_dek_base64, string $dek_iv_base64 ): string {
		unset( $kek, $encrypted_dek_base64, $dek_iv_base64 );
		throw new \RuntimeException( 'Unbound DEK decryption is disabled; authenticate the owning form header first.' );
	}

	/**
	 * Decrypts a DEK using an explicit KEK and AAD (for version-aware rotation).
	 *
	 * @param string $kek                  Raw 32-byte KEK.
	 * @param string $encrypted_dek_base64 Base64-encoded ciphertext+tag.
	 * @param string $dek_iv_base64        Base64-encoded IV.
	 * @param string $aad                  Additional authenticated data.
	 * @return string Raw 32-byte DEK.
	 * @throws \RuntimeException If decryption fails or data is corrupted.
	 */
	private function decrypt_dek_with_kek_and_aad( string $kek, string $encrypted_dek_base64, string $dek_iv_base64, string $aad ): string {
		if ( strlen( $kek ) !== self::KEY_LENGTH ) {
			throw new \RuntimeException( 'KEK must be exactly 32 bytes.' );
		}

		$encrypted_with_tag = base64_decode( $encrypted_dek_base64, true );
		$iv                 = base64_decode( $dek_iv_base64, true );

		if ( false === $encrypted_with_tag || false === $iv ) {
			throw new \RuntimeException( 'Invalid base64 encoding in DEK data.' );
		}

		if ( strlen( $iv ) !== self::IV_LENGTH ) {
			throw new \RuntimeException( // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
				'Invalid IV length: expected ' . (int) self::IV_LENGTH . ' bytes, '
				. 'got ' . strlen( $iv ) . '.' // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
			);
		}

		$min_length = self::KEY_LENGTH + self::TAG_LENGTH;
		if ( strlen( $encrypted_with_tag ) < $min_length ) {
			throw new \RuntimeException( 'Encrypted DEK data is too short.' );
		}

		$tag        = substr( $encrypted_with_tag, -self::TAG_LENGTH );
		$ciphertext = substr( $encrypted_with_tag, 0, -self::TAG_LENGTH );

		$dek = openssl_decrypt(
			$ciphertext,
			self::CIPHER_METHOD,
			$kek,
			OPENSSL_RAW_DATA,
			$iv,
			$tag,
			$aad
		);

		if ( false === $dek ) {
			throw new \RuntimeException(
				'DEK decryption failed. The provided key may be incorrect '
				. 'or the data may have been tampered with.'
			);
		}

		return $dek;
	}

	/**
	 * Decrypts a form DEK using an explicit KEK and stored crypto version.
	 *
	 * @param string $kek             Raw 32-byte KEK.
	 * @param int    $form_id         Form primary key.
	 * @param string $encrypted_dek   Base64-encoded wrapped DEK.
	 * @param string $dek_iv          Base64-encoded IV.
	 * @param int    $version         Explicit form crypto_version.
	 * @return string Raw 32-byte DEK.
	 */
	public function decrypt_form_dek_with_kek( string $kek, int $form_id, string $encrypted_dek, string $dek_iv, int $version, string $crypto_mac ): string {
		if ( CryptoContext::LEGACY_VERSION === $version ) {
			( new CryptoAuthenticator( $this ) )->require_migration_guard_with_kek( $kek );
		}
		( new CryptoAuthenticator( $this ) )->verify_form_mac_with_kek( $kek, $form_id, $version, $encrypted_dek, $dek_iv, $crypto_mac );

		return $this->decrypt_dek_with_kek_and_aad(
			$kek,
			$encrypted_dek,
			$dek_iv,
			CryptoContext::form_dek_wrapper( $form_id, $version )
		);
	}

	/**
	 * Encrypts a DEK using an explicit KEK (for key rotation).
	 *
	 * Unlike encrypt_dek(), this accepts the KEK directly instead of
	 * reading from the DSGVO_FORM_ENCRYPTION_KEY constant.
	 *
	 * @param string $kek Raw 32-byte KEK.
	 * @param string $dek Raw 32-byte DEK to encrypt.
	 * @return array{encrypted_dek: string, dek_iv: string} Base64-encoded values for DB storage.
	 * @throws \RuntimeException If encryption fails.
	 *
	 * @security-critical SEC-SOLL-02 — KEK rotation support
	 */
	public function encrypt_dek_with_kek( string $kek, string $dek ): array {
		return $this->encrypt_dek_with_kek_and_aad( $kek, $dek, '' );
	}

	/**
	 * Encrypts a DEK using an explicit KEK and AAD (for version-aware rotation).
	 *
	 * @param string $kek Raw 32-byte KEK.
	 * @param string $dek Raw 32-byte DEK.
	 * @param string $aad Additional authenticated data.
	 * @return array{encrypted_dek: string, dek_iv: string} Base64-encoded values.
	 * @throws \RuntimeException If encryption fails.
	 */
	public function encrypt_dek_with_kek_and_aad( string $kek, string $dek, string $aad ): array {
		if ( strlen( $kek ) !== self::KEY_LENGTH ) {
			throw new \RuntimeException( 'KEK must be exactly 32 bytes.' );
		}

		if ( strlen( $dek ) !== self::KEY_LENGTH ) {
			throw new \RuntimeException( 'DEK must be exactly 32 bytes.' );
		}

		$iv  = random_bytes( self::IV_LENGTH );
		$tag = '';

		$ciphertext = openssl_encrypt(
			$dek,
			self::CIPHER_METHOD,
			$kek,
			OPENSSL_RAW_DATA,
			$iv,
			$tag,
			$aad,
			self::TAG_LENGTH
		);

		if ( false === $ciphertext ) {
			throw new \RuntimeException( 'DEK encryption failed: ' . esc_html( (string) openssl_error_string() ) );
		}

		return array(
			'encrypted_dek' => base64_encode( $ciphertext . $tag ),
			'dek_iv'        => base64_encode( $iv ),
		);
	}

	/**
	 * Encrypts a form DEK using an explicit KEK and stored crypto version.
	 *
	 * @param string $kek     Raw 32-byte KEK.
	 * @param int    $form_id Form primary key.
	 * @param string $dek     Raw 32-byte DEK.
	 * @param int    $version Explicit form crypto_version.
	 * @return array{encrypted_dek: string, dek_iv: string, crypto_mac: string} Base64-encoded authenticated values.
	 */
	public function encrypt_form_dek_with_kek( string $kek, int $form_id, string $dek, int $version ): array {
		if ( CryptoContext::AAD_VERSION !== $version ) {
			throw new \RuntimeException( 'New form DEK wrappers must use crypto version 1.' );
		}

		$wrapped               = $this->encrypt_dek_with_kek_and_aad( $kek, $dek, CryptoContext::form_dek_wrapper( $form_id, $version ) );
		$wrapped['crypto_mac'] = ( new CryptoAuthenticator( $this ) )->form_mac_with_kek(
			$kek,
			$form_id,
			$version,
			$wrapped['encrypted_dek'],
			$wrapped['dek_iv']
		);

		return $wrapped;
	}

	/**
	 * Derives the HMAC key from an explicit KEK (for key rotation).
	 *
	 * Unlike derive_hmac_key(), this accepts the KEK directly.
	 *
	 * @param string $kek Raw 32-byte KEK.
	 * @return string Raw 32-byte HMAC key.
	 *
	 * @security-critical SEC-SOLL-02 — KEK rotation support
	 */
	public function derive_hmac_key_from_kek( string $kek ): string {
		if ( strlen( $kek ) !== self::KEY_LENGTH ) {
			throw new \RuntimeException( 'KEK must be exactly 32 bytes.' );
		}

		return hash_hmac( 'sha256', self::HMAC_CONTEXT, $kek, true );
	}

	/**
	 * Calculates the HMAC-SHA256 lookup hash using an explicit HMAC key.
	 *
	 * Unlike calculate_lookup_hash(), this accepts the HMAC key directly
	 * instead of deriving it from the KEK constant.
	 *
	 * @param string $hmac_key Raw 32-byte HMAC key.
	 * @param string $email    The email address to hash.
	 * @return string Hex-encoded HMAC-SHA256 hash for DB storage.
	 *
	 * @security-critical SEC-SOLL-02 — KEK rotation support
	 */
	public function calculate_lookup_hash_with_key( string $hmac_key, string $email ): string {
		$email_normalized = strtolower( trim( $email ) );

		return hash_hmac( 'sha256', $email_normalized, $hmac_key );
	}

	/**
	 * Returns the name of the KEK constant for diagnostic purposes.
	 *
	 * @return string The constant name.
	 */
	public function get_kek_constant_name(): string {
		return self::KEK_CONSTANT;
	}
}
