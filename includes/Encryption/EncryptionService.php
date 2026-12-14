<?php
declare(strict_types=1);

namespace WpDsgvoForm\Encryption;

defined( 'ABSPATH' ) || exit;

/**
 * AES-256-GCM encryption service for the DSGVO Form plugin.
 *
 * Provides authenticated encryption for submission data and uploaded files
 * using envelope encryption (KEK → DEK → Data).
 *
 * Security requirements: SEC-ENC-05 through SEC-ENC-12.
 *
 * Storage formats (three distinct packings, each matching its DB schema):
 *
 * | Method             | Format                                       | DB columns              |
 * |--------------------|----------------------------------------------|-------------------------|
 * | encrypt()          | Separate base64: ciphertext, iv, tag         | 3 columns (submissions) |
 * | KeyManager::       | base64(ciphertext + tag) + separate base64(iv)| 2 columns (forms DEK)  |
 * |   encrypt_dek()    |                                              |                         |
 * | encrypt_raw_key()  | base64(iv + tag + ciphertext)                | 1 column (file DEK)     |
 *
 * All formats are cryptographically equivalent (AES-256-GCM); the packing
 * varies to match the number of available DB columns per entity.
 */
class EncryptionService {

	private const CIPHER_METHOD = 'aes-256-gcm';
	private const IV_LENGTH     = 12;
	private const KEY_LENGTH    = 32;
	private const TAG_LENGTH    = 16;

	private KeyManager $key_manager;
	private CryptoAuthenticator $crypto_authenticator;

	/**
	 * @param KeyManager $key_manager Key management service.
	 */
	public function __construct( KeyManager $key_manager ) {
		$this->key_manager          = $key_manager;
		$this->crypto_authenticator = new CryptoAuthenticator( $key_manager );
	}

	/**
	 * Checks whether the encryption system is fully operational.
	 *
	 * Returns false (fail-closed per SEC-ENC-04) if the KEK is missing
	 * or the required OpenSSL cipher is not available.
	 *
	 * @return bool True if encryption can be performed.
	 */
	public function is_available(): bool {
		if ( ! $this->key_manager->is_kek_available() ) {
			return false;
		}

		if ( ! in_array( self::CIPHER_METHOD, openssl_get_cipher_methods(), true ) ) {
			return false;
		}

		return true;
	}

	/**
	 * Encrypts plaintext using AES-256-GCM with a random IV.
	 *
	 * Each call generates a fresh IV (SEC-ENC-06). Returns separate
	 * base64-encoded components matching the DB schema columns.
	 *
	 * @param string $plaintext Data to encrypt.
	 * @param string $key       Raw 256-bit encryption key.
	 * @return array{ciphertext: string, iv: string, tag: string} Base64-encoded values.
	 * @throws \RuntimeException If encryption fails.
	 */
	private function encrypt( string $plaintext, string $key, string $aad = '' ): array {
		$this->validate_key( $key );

		$iv  = random_bytes( self::IV_LENGTH );
		$tag = '';

		$ciphertext = openssl_encrypt(
			$plaintext,
			self::CIPHER_METHOD,
			$key,
			OPENSSL_RAW_DATA,
			$iv,
			$tag,
			$aad,
			self::TAG_LENGTH
		);

		if ( false === $ciphertext ) {
			throw new \RuntimeException( 'Encryption failed: ' . esc_html( (string) openssl_error_string() ) );
		}

		return array(
			'ciphertext' => base64_encode( $ciphertext ),
			'iv'         => base64_encode( $iv ),
			'tag'        => base64_encode( $tag ),
		);
	}

	/**
	 * Decrypts AES-256-GCM ciphertext.
	 *
	 * Verifies the authentication tag to detect tampering (SEC-ENC-05).
	 *
	 * @param string $ciphertext_base64 Base64-encoded ciphertext.
	 * @param string $iv_base64         Base64-encoded initialization vector.
	 * @param string $tag_base64        Base64-encoded GCM authentication tag.
	 * @param string $key               Raw 256-bit encryption key.
	 * @return string Decrypted plaintext.
	 * @throws \RuntimeException If decryption fails or data was tampered with.
	 */
	private function decrypt(
		string $ciphertext_base64,
		string $iv_base64,
		string $tag_base64,
		string $key,
		string $aad = ''
	): string {
		$this->validate_key( $key );

		$ciphertext = base64_decode( $ciphertext_base64, true );
		$iv         = base64_decode( $iv_base64, true );
		$tag        = base64_decode( $tag_base64, true );

		if ( false === $ciphertext || false === $iv || false === $tag ) {
			throw new \RuntimeException( 'Invalid base64 encoding in encrypted data.' );
		}

		if ( strlen( $iv ) !== self::IV_LENGTH ) {
			throw new \RuntimeException( // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
				'Invalid IV length: expected ' . (int) self::IV_LENGTH
				. ' bytes, got ' . strlen( $iv ) . '.' // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
			);
		}

		if ( strlen( $tag ) !== self::TAG_LENGTH ) {
			throw new \RuntimeException( // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
				'Invalid authentication tag length: expected ' . (int) self::TAG_LENGTH
				. ' bytes, got ' . strlen( $tag ) . '.' // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
			);
		}

		$plaintext = openssl_decrypt(
			$ciphertext,
			self::CIPHER_METHOD,
			$key,
			OPENSSL_RAW_DATA,
			$iv,
			$tag,
			$aad
		);

		if ( false === $plaintext ) {
			throw new \RuntimeException(
				'Decryption failed. The key may be incorrect or the data '
				. 'may have been tampered with.'
			);
		}

		return $plaintext;
	}

	/**
	 * Encrypts submission data for DB storage.
	 *
	 * JSON-encodes the field values and encrypts with the form's DEK (SEC-ENC-10).
	 * Returns values matching the dsgvo_submissions table columns.
	 *
	 * @param array<string, mixed> $data                   Form field values as associative array.
	 * @param string $encrypted_dek_base64   Base64-encoded encrypted DEK from dsgvo_forms.
	 * @param string $dek_iv_base64          Base64-encoded DEK IV from dsgvo_forms.
	 * @return array{encrypted_data: string, iv: string, auth_tag: string} Base64-encoded values.
	 * @throws \RuntimeException If encryption fails.
	 */
	public function encrypt_submission(
		array $data,
		string $encrypted_dek_base64,
		string $dek_iv_base64
	): array {
		unset( $data, $encrypted_dek_base64, $dek_iv_base64 );
		throw new \RuntimeException( 'Unbound submission encryption is disabled; reserve row IDs and use versioned encryption.' );
	}

	/**
	 * Decrypts submission data from DB storage.
	 *
	 * @param string $encrypted_data_base64  Base64-encoded ciphertext from dsgvo_submissions.
	 * @param string $iv_base64              Base64-encoded IV from dsgvo_submissions.
	 * @param string $auth_tag_base64        Base64-encoded auth tag from dsgvo_submissions.
	 * @param string $encrypted_dek_base64   Base64-encoded encrypted DEK from dsgvo_forms.
	 * @param string $dek_iv_base64          Base64-encoded DEK IV from dsgvo_forms.
	 * @param array<string, mixed>|null $crypto_context Authenticated row metadata.
	 * @return array<string, mixed> Decrypted form field values.
	 * @throws CryptoHeaderMigrationRequired If authenticated row context/MACs are missing.
	 * @throws \RuntimeException If authentication fails or JSON is invalid.
	 */
	public function decrypt_submission(
		string $encrypted_data_base64,
		string $iv_base64,
		string $auth_tag_base64,
		string $encrypted_dek_base64,
		string $dek_iv_base64,
		?array $crypto_context = null
	): array {
		if ( null === $crypto_context
			|| ! isset( $crypto_context['form_crypto_mac'], $crypto_context['submission_crypto_mac'] )
			|| ! is_string( $crypto_context['form_crypto_mac'] )
			|| '' === $crypto_context['form_crypto_mac']
			|| ! is_string( $crypto_context['submission_crypto_mac'] )
			|| '' === $crypto_context['submission_crypto_mac']
		) {
			throw new CryptoHeaderMigrationRequired( 'Authenticated submission MAC context is required before decryption.' );
		}
		if ( ! isset( $crypto_context['form_id'], $crypto_context['submission_id'], $crypto_context['form_crypto_version'], $crypto_context['submission_crypto_version'] )
			|| ! is_int( $crypto_context['form_id'] )
			|| ! is_int( $crypto_context['submission_id'] )
			|| ! is_int( $crypto_context['form_crypto_version'] )
			|| ! is_int( $crypto_context['submission_crypto_version'] )
			|| ! array_key_exists( 'email_lookup_hash', $crypto_context )
			|| ( null !== $crypto_context['email_lookup_hash'] && ! is_string( $crypto_context['email_lookup_hash'] ) )
		) {
			throw new \RuntimeException( 'Submission authenticated decrypt context is malformed.' );
		}

		return $this->decrypt_submission_versioned(
			$encrypted_data_base64,
			$iv_base64,
			$auth_tag_base64,
			$encrypted_dek_base64,
			$dek_iv_base64,
			$crypto_context['form_id'],
			$crypto_context['submission_id'],
			$crypto_context['form_crypto_version'],
			$crypto_context['submission_crypto_version'],
			$crypto_context['form_crypto_mac'],
			$crypto_context['submission_crypto_mac'],
			$crypto_context['email_lookup_hash']
		);
	}

	/**
	 * Encrypts submission data with version- and row-bound authenticated context.
	 *
	 * @param array<string, mixed> $data                     Validated field values.
	 * @param string               $encrypted_form_dek       Form-DEK wrapper.
	 * @param string               $form_dek_iv              Form-DEK wrapper IV.
	 * @param int                  $form_id                  Form primary key.
	 * @param int                  $submission_id            Reserved submission primary key.
	 * @param int                  $form_crypto_version      Explicit form wrapper version.
	 * @param int                  $submission_crypto_version Explicit submission version.
	 * @param string               $form_crypto_mac          Authenticated form-wrapper MAC.
	 * @param string|null          $email_lookup_hash        Lookup hash authenticated with the submission row.
	 * @return array{encrypted_data: string, iv: string, auth_tag: string, crypto_version: int, crypto_mac: string}
	 */
	public function encrypt_submission_versioned(
		array $data,
		string $encrypted_form_dek,
		string $form_dek_iv,
		int $form_id,
		int $submission_id,
		int $form_crypto_version,
		string $form_crypto_mac,
		?string $email_lookup_hash,
		int $submission_crypto_version = CryptoContext::AAD_VERSION
	): array {
		if ( CryptoContext::AAD_VERSION !== $submission_crypto_version ) {
			throw new \RuntimeException( 'New submissions must use crypto version 1.' );
		}

		$dek        = $this->key_manager->decrypt_form_dek( $form_id, $encrypted_form_dek, $form_dek_iv, $form_crypto_version, $form_crypto_mac );
		$json       = json_encode( $data, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR );
		$aad        = CryptoContext::submission( $form_id, $submission_id, $submission_crypto_version );
		$enc        = $this->encrypt( $json, $dek, $aad );
		$crypto_mac = $this->crypto_authenticator->submission_mac(
			$form_id,
			$submission_id,
			$submission_crypto_version,
			$enc['ciphertext'],
			$enc['iv'],
			$enc['tag'],
			$email_lookup_hash
		);

		return array(
			'encrypted_data' => $enc['ciphertext'],
			'iv'             => $enc['iv'],
			'auth_tag'       => $enc['tag'],
			'crypto_version' => $submission_crypto_version,
			'crypto_mac'     => $crypto_mac,
		);
	}

	/**
	 * Decrypts submission data using explicit row crypto versions and AAD.
	 *
	 * A legacy empty-AAD decrypt is only selected when the stored version is 0.
	 * Unknown versions and authentication failures throw without fallback.
	 *
	 * @param string $encrypted_data_base64 Encrypted submission payload.
	 * @param string $iv_base64             Submission IV.
	 * @param string $auth_tag_base64       Submission authentication tag.
	 * @param string $encrypted_form_dek    Form-DEK wrapper.
	 * @param string $form_dek_iv           Form-DEK wrapper IV.
	 * @param int    $form_id               Form primary key.
	 * @param int    $submission_id         Submission primary key.
	 * @param int    $form_crypto_version   Explicit form wrapper version.
	 * @param int    $submission_version    Explicit submission crypto_version.
	 * @param string $form_crypto_mac Form-wrapper MAC.
	 * @param string $submission_crypto_mac Submission-row MAC.
	 * @param string|null $email_lookup_hash Stored subject lookup hash.
	 * @return array<string, mixed> Decrypted form field values.
	 */
	public function decrypt_submission_versioned(
		string $encrypted_data_base64,
		string $iv_base64,
		string $auth_tag_base64,
		string $encrypted_form_dek,
		string $form_dek_iv,
		int $form_id,
		int $submission_id,
		int $form_crypto_version,
		int $submission_version,
		string $form_crypto_mac,
		string $submission_crypto_mac,
		?string $email_lookup_hash
	): array {
		$this->crypto_authenticator->verify_submission_mac(
			$form_id,
			$submission_id,
			$submission_version,
			$encrypted_data_base64,
			$iv_base64,
			$auth_tag_base64,
			$email_lookup_hash,
			$submission_crypto_mac
		);
		$this->crypto_authenticator->verify_form_mac(
			$form_id,
			$form_crypto_version,
			$encrypted_form_dek,
			$form_dek_iv,
			$form_crypto_mac
		);

		$dek  = $this->key_manager->decrypt_form_dek( $form_id, $encrypted_form_dek, $form_dek_iv, $form_crypto_version, $form_crypto_mac );
		$json = $this->decrypt(
			$encrypted_data_base64,
			$iv_base64,
			$auth_tag_base64,
			$dek,
			CryptoContext::submission( $form_id, $submission_id, $submission_version )
		);

		$data = json_decode( $json, true, 512, JSON_THROW_ON_ERROR );

		if ( ! is_array( $data ) ) {
			throw new \RuntimeException( 'Decrypted submission data is not a valid JSON object.' );
		}

		return $data;
	}

	/**
	 * Authenticated submission decrypt for KEK rotation before wp-config is updated.
	 *
	 * This is the only submission decrypt path accepting an explicit KEK. It
	 * verifies stored row MACs and any required legacy guard before unwrapping or
	 * decrypting payload data.
	 *
	 * @param string      $encrypted_data_base64 Encrypted submission payload.
	 * @param string      $iv_base64             Submission IV.
	 * @param string      $auth_tag_base64       Submission GCM tag.
	 * @param string      $encrypted_form_dek    Form wrapper rewrapped under explicit KEK.
	 * @param string      $form_dek_iv           Form wrapper IV.
	 * @param int         $form_id               Stable form ID.
	 * @param int         $submission_id         Stable submission ID.
	 * @param int         $form_version          Explicit form-wrapper version.
	 * @param int         $submission_version    Explicit submission version.
	 * @param string      $form_mac              Stored form wrapper MAC.
	 * @param string      $submission_mac        Stored submission MAC.
	 * @param string|null $email_lookup_hash     Stored subject lookup metadata.
	 * @param string      $kek                   Explicit raw 32-byte KEK.
	 * @return array<string, mixed> Decrypted field values.
	 */
	public function decrypt_submission_with_kek(
		string $encrypted_data_base64,
		string $iv_base64,
		string $auth_tag_base64,
		string $encrypted_form_dek,
		string $form_dek_iv,
		int $form_id,
		int $submission_id,
		int $form_version,
		int $submission_version,
		string $form_mac,
		string $submission_mac,
		?string $email_lookup_hash,
		string $kek
	): array {
		if ( CryptoContext::LEGACY_VERSION === $form_version || CryptoContext::LEGACY_VERSION === $submission_version ) {
			$this->crypto_authenticator->require_migration_guard_with_kek( $kek );
		}

		$this->crypto_authenticator->verify_submission_mac_with_kek(
			$kek,
			$form_id,
			$submission_id,
			$submission_version,
			$encrypted_data_base64,
			$iv_base64,
			$auth_tag_base64,
			$email_lookup_hash,
			$submission_mac
		);
		$this->crypto_authenticator->verify_form_mac_with_kek(
			$kek,
			$form_id,
			$form_version,
			$encrypted_form_dek,
			$form_dek_iv,
			$form_mac
		);

		$dek  = $this->key_manager->decrypt_form_dek_with_kek( $kek, $form_id, $encrypted_form_dek, $form_dek_iv, $form_version, $form_mac );
		$json = $this->decrypt(
			$encrypted_data_base64,
			$iv_base64,
			$auth_tag_base64,
			$dek,
			CryptoContext::submission( $form_id, $submission_id, $submission_version )
		);
		$data = json_decode( $json, true, 512, JSON_THROW_ON_ERROR );

		if ( ! is_array( $data ) ) {
			throw new \RuntimeException( 'Decrypted submission data is not a valid JSON object.' );
		}

		return $data;
	}

	/**
	 * Encrypts file contents with a per-file DEK.
	 *
	 * Architecture (§3.4): Each file gets its own DEK, which is encrypted
	 * with the form's DEK for storage in dsgvo_submission_files.encrypted_key.
	 *
	 * @param string $file_contents              Raw file content.
	 * @param string $encrypted_form_dek_base64  Base64-encoded encrypted form DEK.
	 * @param string $form_dek_iv_base64         Base64-encoded form DEK IV.
	 * @return array{encrypted_content: string, iv: string, tag: string, encrypted_key: string}
	 */
	public function encrypt_file(
		string $file_contents,
		string $encrypted_form_dek_base64,
		string $form_dek_iv_base64
	): array {
		unset( $file_contents, $encrypted_form_dek_base64, $form_dek_iv_base64 );
		throw new \RuntimeException( 'Unbound file encryption is disabled; a reserved file ID and authenticated row context are required.' );
	}

	/**
	 * Decrypts file contents.
	 *
	 * @param string $encrypted_content_base64   Base64-encoded encrypted file content.
	 * @param string $iv_base64                  Base64-encoded IV.
	 * @param string $tag_base64                 Base64-encoded authentication tag.
	 * @param string $encrypted_key_base64       Base64-encoded encrypted file-DEK (packed).
	 * @param string $encrypted_form_dek_base64  Base64-encoded encrypted form DEK.
	 * @param string $form_dek_iv_base64         Base64-encoded form DEK IV.
	 * @return string Raw file contents.
	 */
	public function decrypt_file(
		string $encrypted_content_base64,
		string $iv_base64,
		string $tag_base64,
		string $encrypted_key_base64,
		string $encrypted_form_dek_base64,
		string $form_dek_iv_base64
	): string {
		unset( $encrypted_content_base64, $iv_base64, $tag_base64, $encrypted_key_base64, $encrypted_form_dek_base64, $form_dek_iv_base64 );
		throw new \RuntimeException( 'Unbound file decryption is disabled; verify the row MACs and use versioned decryption.' );
	}

	/**
	 * Encrypts a file and its dedicated DEK with distinct row-bound AAD domains.
	 *
	 * @param string $file_contents Raw file content.
	 * @param string $encrypted_form_dek Form-DEK wrapper.
	 * @param string $form_dek_iv Form-DEK wrapper IV.
	 * @param int    $form_id Form primary key.
	 * @param int    $submission_id Reserved submission primary key.
	 * @param int    $file_id Stable reserved file-row primary key.
	 * @param int    $field_id Field primary key.
	 * @param int    $form_crypto_version Explicit form wrapper version.
	 * @param string $form_crypto_mac Authenticated form-wrapper MAC.
	 * @param int    $file_crypto_version Explicit file crypto version.
	 * @return array{encrypted_content: string, iv: string, tag: string, encrypted_key: string, crypto_version: int}
	 */
	public function encrypt_file_versioned(
		string $file_contents,
		string $encrypted_form_dek,
		string $form_dek_iv,
		int $form_id,
		int $submission_id,
		int $file_id,
		int $field_id,
		int $form_crypto_version,
		string $form_crypto_mac,
		int $file_crypto_version = CryptoContext::AAD_VERSION
	): array {
		if ( CryptoContext::AAD_VERSION !== $file_crypto_version ) {
			throw new \RuntimeException( 'New files must use crypto version 1.' );
		}

		$form_dek  = $this->key_manager->decrypt_form_dek(
			$form_id,
			$encrypted_form_dek,
			$form_dek_iv,
			$form_crypto_version,
			$form_crypto_mac
		);
		$file_dek  = $this->key_manager->generate_dek();
		$context   = CryptoContext::file_content( $form_id, $submission_id, $file_id, $field_id, $file_crypto_version );
		$encrypted = $this->encrypt( $file_contents, $file_dek, $context );
		$wrapped   = $this->encrypt_raw_key(
			$file_dek,
			$form_dek,
			CryptoContext::file_dek_wrapper( $form_id, $submission_id, $file_id, $field_id, $file_crypto_version )
		);

		return array(
			'encrypted_content' => $encrypted['ciphertext'],
			'iv'                => $encrypted['iv'],
			'tag'               => $encrypted['tag'],
			'encrypted_key'     => $wrapped,
			'crypto_version'    => $file_crypto_version,
		);
	}

	/**
	 * Decrypts a file using its explicit versions and row-bound AAD.
	 *
	 * @param string $encrypted_content_base64 Encrypted file payload.
	 * @param string $iv_base64 File IV.
	 * @param string $tag_base64 File authentication tag.
	 * @param string $encrypted_key_base64 Wrapped file DEK.
	 * @param string $encrypted_form_dek Form-DEK wrapper.
	 * @param string $form_dek_iv Form-DEK wrapper IV.
	 * @param int    $form_id Form primary key.
	 * @param int    $submission_id Submission primary key.
	 * @param int    $file_id Stable file-row primary key.
	 * @param int    $field_id Field primary key.
	 * @param int    $form_crypto_version Explicit form wrapper version.
	 * @param string $form_crypto_mac Authenticated form-wrapper MAC.
	 * @param int    $file_crypto_version Explicit file crypto_version.
	 * @param string $file_crypto_mac Authenticated file-row MAC.
	 * @param string $crypto_cipher_hash SHA-256 hash of complete packed encrypted file.
	 * @param string $file_path Authenticated stored path.
	 * @param string $original_name Authenticated original filename.
	 * @param string $mime_type Authenticated MIME type.
	 * @param int    $file_size Authenticated file size.
	 * @return string Raw file contents.
	 */
	public function decrypt_file_versioned(
		string $encrypted_content_base64,
		string $iv_base64,
		string $tag_base64,
		string $encrypted_key_base64,
		string $encrypted_form_dek,
		string $form_dek_iv,
		int $form_id,
		int $submission_id,
		int $file_id,
		int $field_id,
		int $form_crypto_version,
		string $form_crypto_mac,
		int $file_crypto_version,
		string $file_crypto_mac,
		string $crypto_cipher_hash,
		string $file_path,
		string $original_name,
		string $mime_type,
		int $file_size
	): string {
		$this->crypto_authenticator->verify_file_mac(
			$form_id,
			$submission_id,
			$file_id,
			$field_id,
			$file_crypto_version,
			$file_path,
			$original_name,
			$mime_type,
			$file_size,
			$encrypted_content_base64,
			$iv_base64,
			$tag_base64,
			$crypto_cipher_hash,
			$encrypted_key_base64,
			$file_crypto_mac
		);
		$this->crypto_authenticator->verify_form_mac( $form_id, $form_crypto_version, $encrypted_form_dek, $form_dek_iv, $form_crypto_mac );

		$form_dek = $this->key_manager->decrypt_form_dek(
			$form_id,
			$encrypted_form_dek,
			$form_dek_iv,
			$form_crypto_version,
			$form_crypto_mac
		);
		$file_dek = $this->decrypt_raw_key(
			$encrypted_key_base64,
			$form_dek,
			CryptoContext::file_dek_wrapper( $form_id, $submission_id, $file_id, $field_id, $file_crypto_version )
		);

		return $this->decrypt(
			$encrypted_content_base64,
			$iv_base64,
			$tag_base64,
			$file_dek,
			CryptoContext::file_content( $form_id, $submission_id, $file_id, $field_id, $file_crypto_version )
		);
	}

	/**
	 * Calculates the HMAC-SHA256 lookup hash for an email address.
	 *
	 * Convenience method that delegates to KeyManager (SEC-ENC-13/14).
	 *
	 * @param string $email The email address to hash.
	 * @return string Hex-encoded HMAC-SHA256 hash.
	 */
	public function calculate_email_lookup_hash( string $email ): string {
		return $this->key_manager->calculate_lookup_hash( $email );
	}

	/**
	 * Returns the KeyManager instance.
	 *
	 * @return KeyManager
	 */
	public function get_key_manager(): KeyManager {
		return $this->key_manager;
	}

	/**
	 * Encrypts a raw key with another key, packing IV+tag+ciphertext into one base64 blob.
	 *
	 * Used for file-DEK encryption with form-DEK.
	 *
	 * @param string $key_to_encrypt Raw key bytes to encrypt.
	 * @param string $wrapping_key   Raw key bytes to encrypt with.
	 * @return string Base64-encoded packed blob (iv + tag + ciphertext).
	 * @throws \RuntimeException If encryption fails.
	 */
	private function encrypt_raw_key( string $key_to_encrypt, string $wrapping_key, string $aad = '' ): string {
		$this->validate_key( $wrapping_key );

		$iv  = random_bytes( self::IV_LENGTH );
		$tag = '';

		$ciphertext = openssl_encrypt(
			$key_to_encrypt,
			self::CIPHER_METHOD,
			$wrapping_key,
			OPENSSL_RAW_DATA,
			$iv,
			$tag,
			$aad,
			self::TAG_LENGTH
		);

		if ( false === $ciphertext ) {
			throw new \RuntimeException( 'Key encryption failed: ' . esc_html( (string) openssl_error_string() ) );
		}

		return base64_encode( $iv . $tag . $ciphertext );
	}

	/**
	 * Decrypts a raw key from a packed base64 blob (iv + tag + ciphertext).
	 *
	 * @param string $packed_base64 Base64-encoded packed blob.
	 * @param string $wrapping_key  Raw key bytes to decrypt with.
	 * @return string Raw decrypted key bytes.
	 * @throws \RuntimeException If decryption fails.
	 */
	private function decrypt_raw_key( string $packed_base64, string $wrapping_key, string $aad = '' ): string {
		$this->validate_key( $wrapping_key );

		$packed = base64_decode( $packed_base64, true );

		if ( false === $packed ) {
			throw new \RuntimeException( 'Invalid base64 encoding in encrypted key.' );
		}

		$min_length = self::IV_LENGTH + self::TAG_LENGTH + 1;
		if ( strlen( $packed ) < $min_length ) {
			throw new \RuntimeException( 'Encrypted key data is too short.' );
		}

		$iv         = substr( $packed, 0, self::IV_LENGTH );
		$tag        = substr( $packed, self::IV_LENGTH, self::TAG_LENGTH );
		$ciphertext = substr( $packed, self::IV_LENGTH + self::TAG_LENGTH );

		$key = openssl_decrypt(
			$ciphertext,
			self::CIPHER_METHOD,
			$wrapping_key,
			OPENSSL_RAW_DATA,
			$iv,
			$tag,
			$aad
		);

		if ( false === $key ) {
			throw new \RuntimeException(
				'Key decryption failed. The wrapping key may be incorrect '
				. 'or the data may have been tampered with.'
			);
		}

		return $key;
	}

	/**
	 * Validates that a key is the correct length.
	 *
	 * @param string $key Raw key bytes.
	 * @throws \RuntimeException If key length is incorrect.
	 */
	private function validate_key( string $key ): void {
		if ( strlen( $key ) !== self::KEY_LENGTH ) {
			throw new \RuntimeException( // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
				'Encryption key must be exactly ' . (int) self::KEY_LENGTH . ' bytes (256 bits), '
				. 'got ' . strlen( $key ) . '.' // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
			);
		}
	}
}
