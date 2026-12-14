<?php
/**
 * Unit tests for Form model.
 *
 * @package WpDsgvoForm\Tests\Unit\Models
 */

declare(strict_types=1);

namespace WpDsgvoForm\Tests\Unit\Models;

use WpDsgvoForm\Models\Form;
use WpDsgvoForm\Encryption\KeyManager;
use WpDsgvoForm\Tests\TestCase;
use Brain\Monkey\Functions;
use Mockery;

/**
 * Tests for Form CRUD, validation, caching, and consent versioning.
 *
 * Covers: find (cache hit/miss), find_by_slug, find_all, save (insert/update),
 * delete, validate, consent version auto-increment, DEK generation requirement,
 * slug uniqueness.
 */
class FormTest extends TestCase {

	private object $wpdb;

	protected function setUp(): void {
		parent::setUp();

		$this->wpdb         = Mockery::mock( 'wpdb' );
		$this->wpdb->prefix = 'wp_';
		$this->wpdb->insert_id  = 0;
		$this->wpdb->last_error = '';
		$GLOBALS['wpdb']    = $this->wpdb;
		$this->wpdb->shouldReceive( 'prepare' )->byDefault()->andReturnUsing(
			static fn ( string $sql ): string => str_contains( $sql, 'SHOW TABLE STATUS LIKE' ) ? 'SHOW TABLE STATUS' : 'SQL'
		);
		$this->wpdb->shouldReceive( 'esc_like' )->byDefault()->andReturnUsing(
			static fn ( string $value ): string => addcslashes( $value, '_%\\' )
		);
		$this->wpdb->shouldReceive( 'get_row' )->byDefault()->andReturnUsing(
			static function ( string $sql ) {
				return str_contains( $sql, 'SHOW TABLE STATUS' ) ? array( 'Engine' => 'InnoDB' ) : null;
			}
		);
		$this->wpdb->shouldReceive( 'get_var' )->byDefault()->andReturn( null );
		$this->wpdb->shouldReceive( 'query' )->byDefault()->andReturn( 1 );
		$this->wpdb->shouldReceive( 'update' )->byDefault()->andReturn( 1 );
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
		parent::tearDown();
	}

	/**
	 * Helper: returns a database row array representing a stored form.
	 */
	private function make_row( array $overrides = [] ): array {
		return array_merge(
			[
				'id'              => '1',
				'title'           => 'Kontaktformular',
				'slug'            => 'kontaktformular',
				'description'     => 'Beschreibung',
				'success_message' => 'Danke',
				'email_subject'   => 'Neue Anfrage',
				'email_template'  => '{{name}}',
				'is_active'       => '1',
				'retention_days'  => '90',
				'encrypted_dek'   => 'enc_dek_data',
				'dek_iv'          => 'iv_data',
				'legal_basis'     => 'consent',
				'purpose'         => 'Kontaktaufnahme',
				'consent_text'    => 'Ich stimme zu.',
				'consent_version' => '1',
				'created_at'      => '2026-01-01 00:00:00',
				'updated_at'      => '2026-01-01 00:00:00',
			],
			$overrides
		);
	}

	/**
	 * Provides a test-only wrapped-DEK fixture with the required V1 form header.
	 */
	private function make_insert_key_manager(): Mockery\MockInterface {
		$key_manager = Mockery::mock( KeyManager::class );
		$key_manager->shouldReceive( 'generate_dek' )->once()->andReturn( 'fixture-form-dek' );
		$key_manager->shouldReceive( 'encrypt_dek' )->once()->with( 'fixture-form-dek' )->andReturn(
			array( 'encrypted_dek' => 'temporary-wrapper', 'dek_iv' => 'temporary-iv' )
		);
		$key_manager->shouldReceive( 'encrypt_form_dek' )->once()->with(
			Mockery::type( 'int' ),
			'fixture-form-dek',
			\WpDsgvoForm\Encryption\CryptoContext::AAD_VERSION
		)->andReturn(
			array(
				'encrypted_dek' => 'fixture-v1-wrapper',
				'dek_iv'        => 'fixture-v1-iv',
				'crypto_mac'    => str_repeat( 'a', 64 ),
			)
		);
		return $key_manager;
	}

	// ------------------------------------------------------------------
	// get_table_name
	// ------------------------------------------------------------------

	public function test_get_table_name_uses_wpdb_prefix(): void {
		$this->assertSame( 'wp_dsgvo_forms', Form::get_table_name() );
	}

	// ------------------------------------------------------------------
	// find — cache hit
	// ------------------------------------------------------------------

	public function test_find_returns_cached_form_instance(): void {
		$cached_form     = new Form();
		$cached_form->id = 42;

		Functions\expect( 'get_transient' )
			->once()
			->with( 'dsgvo_form_42' )
			->andReturn( $cached_form );

		$result = Form::find( 42 );

		$this->assertSame( $cached_form, $result );
	}

	// ------------------------------------------------------------------
	// find — cache miss, DB hit
	// ------------------------------------------------------------------

	public function test_find_queries_db_on_cache_miss_and_caches_result(): void {
		Functions\expect( 'get_transient' )
			->once()
			->with( 'dsgvo_form_1' )
			->andReturn( false );

		$row = $this->make_row();

		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn( $row );

		$cached_form = null;
		Functions\expect( 'set_transient' )
			->once()
			->andReturnUsing(
				function ( string $key, $value, int $ttl ) use ( &$cached_form ): bool {
					$this->assertSame( 'dsgvo_form_1', $key );
					$this->assertSame( 3600, $ttl );
					$cached_form = $value;
					return true;
				}
			);

		$result = Form::find( 1 );

		$this->assertInstanceOf( Form::class, $result );
		$this->assertSame( 1, $result->id );
		$this->assertSame( 'Kontaktformular', $result->title );
		$this->assertSame( 'kontaktformular', $result->slug );
		$this->assertSame( 90, $result->retention_days );
		$this->assertSame( 'consent', $result->legal_basis );
		$this->assertSame( $result, $cached_form );
	}

	// ------------------------------------------------------------------
	// find — cache miss, DB miss
	// ------------------------------------------------------------------

	public function test_find_returns_null_when_not_in_db(): void {
		Functions\expect( 'get_transient' )
			->once()
			->andReturn( false );

		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn( null );

		$this->assertNull( Form::find( 999 ) );
	}

	// ------------------------------------------------------------------
	// find_by_slug
	// ------------------------------------------------------------------

	public function test_find_by_slug_returns_form(): void {
		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )
			->once()
			->andReturn( $this->make_row( [ 'slug' => 'kontakt' ] ) );

		$result = Form::find_by_slug( 'kontakt' );

		$this->assertInstanceOf( Form::class, $result );
		$this->assertSame( 'kontakt', $result->slug );
	}

	public function test_find_by_slug_returns_null_when_not_found(): void {
		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn( null );

		$this->assertNull( Form::find_by_slug( 'nonexistent' ) );
	}

	// ------------------------------------------------------------------
	// find_all
	// ------------------------------------------------------------------

	public function test_find_all_returns_all_forms(): void {
		$rows = [
			$this->make_row( [ 'id' => '1', 'title' => 'Form A' ] ),
			$this->make_row( [ 'id' => '2', 'title' => 'Form B' ] ),
		];

		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->once()->andReturn( $rows );

		$forms = Form::find_all();

		$this->assertCount( 2, $forms );
		$this->assertSame( 'Form A', $forms[0]->title );
		$this->assertSame( 'Form B', $forms[1]->title );
	}

	public function test_find_all_active_only_filters_by_is_active(): void {
		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->once()->andReturn( [] );

		$forms = Form::find_all( true );

		$this->assertSame( [], $forms );
	}

	public function test_find_all_returns_empty_array_on_null_results(): void {
		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_results' )->once()->andReturn( null );

		$forms = Form::find_all();

		$this->assertSame( [], $forms );
	}

	// ------------------------------------------------------------------
	// validate — title required
	// ------------------------------------------------------------------

	public function test_validate_rejects_empty_title(): void {
		$form        = new Form();
		$form->title = '';

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'Form title must not be empty.' );

		$form->save();
	}

	public function test_validate_rejects_whitespace_only_title(): void {
		$form        = new Form();
		$form->title = '   ';

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'Form title must not be empty.' );

		$form->save();
	}

	// ------------------------------------------------------------------
	// validate — retention_days (DPO-FINDING-01)
	// ------------------------------------------------------------------

	public function test_validate_rejects_retention_days_zero(): void {
		$form                 = new Form();
		$form->title          = 'Test';
		$form->retention_days = 0;

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'Retention days must be between 1 and 3650' );

		$form->save();
	}

	public function test_validate_rejects_retention_days_over_3650(): void {
		$form                 = new Form();
		$form->title          = 'Test';
		$form->retention_days = 3651;

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'Retention days must be between 1 and 3650' );

		$form->save();
	}

	public function test_validate_accepts_retention_days_at_boundaries(): void {
		$form                 = new Form();
		$form->title          = 'Min';
		$form->retention_days = 1;

		Functions\when( 'sanitize_title' )->returnArg();
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		// Should pass validation but fail at KeyManager check.
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'KeyManager is required' );

		$form->save();
	}

	public function test_validate_accepts_retention_days_max(): void {
		$form                 = new Form();
		$form->title          = 'Max';
		$form->retention_days = 3650;

		Functions\when( 'sanitize_title' )->returnArg();
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'KeyManager is required' );

		$form->save();
	}

	// ------------------------------------------------------------------
	// validate — legal_basis (SEC-DSGVO-14)
	// ------------------------------------------------------------------

	public function test_validate_rejects_invalid_legal_basis(): void {
		$form              = new Form();
		$form->title       = 'Test';
		$form->legal_basis = 'legitimate_interest';

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'Legal basis must be "consent" or "contract"' );

		$form->save();
	}

	public function test_validate_accepts_contract_legal_basis(): void {
		$form              = new Form();
		$form->title       = 'Vertrag';
		$form->legal_basis = 'contract';

		Functions\when( 'sanitize_title' )->returnArg();
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'KeyManager is required' );

		$form->save();
	}

	// ------------------------------------------------------------------
	// save — insert requires KeyManager
	// ------------------------------------------------------------------

	public function test_insert_throws_without_key_manager(): void {
		$form        = new Form();
		$form->title = 'Neues Formular';

		Functions\when( 'sanitize_title' )->returnArg();

		// ensure_unique_slug DB check.
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'KeyManager is required when creating a new form' );

		$form->save();
	}

	// ------------------------------------------------------------------
	// save — insert with KeyManager
	// ------------------------------------------------------------------

	public function test_insert_generates_dek_and_stores_form(): void {
		$form        = new Form();
		$form->title = 'Neues Formular';

		Functions\when( 'sanitize_title' )->returnArg();

		// ensure_unique_slug — slug is unique.
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		$key_manager = $this->make_insert_key_manager();

		$inserted_data = null;
		$this->wpdb->shouldReceive( 'insert' )
			->once()
			->andReturnUsing(
				function ( string $table, array $data ) use ( &$inserted_data ): int {
					$inserted_data = $data;
					return 1;
				}
			);
		$updated_header = null;
		$this->wpdb->shouldReceive( 'update' )->once()->andReturnUsing(
			function ( string $table, array $data ) use ( &$updated_header ): int {
				$updated_header = $data;
				return 1;
			}
		);
		$this->wpdb->insert_id = 7;

		$id = $form->save( $key_manager );

		$this->assertSame( 7, $id );
		$this->assertSame( 7, $form->id );
		$this->assertSame( 'fixture-v1-wrapper', $form->encrypted_dek );
		$this->assertSame( 'fixture-v1-iv', $form->dek_iv );
		$this->assertSame( 1, $form->consent_version );
		$this->assertSame( 1, $inserted_data['crypto_version'] );
		$this->assertNull( $inserted_data['crypto_mac'] );
		$this->assertSame( 'temporary-wrapper', $inserted_data['encrypted_dek'] );
		$this->assertSame( array( 'encrypted_dek' => 'fixture-v1-wrapper', 'dek_iv' => 'fixture-v1-iv', 'crypto_mac' => str_repeat( 'a', 64 ) ), $updated_header );
		$this->assertSame( str_repeat( 'a', 64 ), $form->crypto_mac );
	}

	// ------------------------------------------------------------------
	// save — insert failure (insert_id = 0)
	// ------------------------------------------------------------------

	public function test_insert_throws_on_db_failure(): void {
		$form        = new Form();
		$form->title = 'Fail';

		Functions\when( 'sanitize_title' )->returnArg();

		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		$key_manager = Mockery::mock( KeyManager::class );
		$key_manager->shouldReceive( 'generate_dek' )->andReturn( 'fixture-form-dek' );
		$key_manager->shouldReceive( 'encrypt_dek' )->andReturn( array( 'encrypted_dek' => 'temporary-wrapper', 'dek_iv' => 'temporary-iv' ) );

		$this->wpdb->shouldReceive( 'insert' )->once()->andReturn( false );
		$this->wpdb->insert_id  = 0;
		$this->wpdb->last_error = 'Duplicate entry';

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'Failed to insert form' );

		$form->save( $key_manager );
	}

	// ------------------------------------------------------------------
	// save — slug generation via sanitize_title
	// ------------------------------------------------------------------

	public function test_insert_generates_slug_from_title(): void {
		$form        = new Form();
		$form->title = 'Mein Formular';

		Functions\expect( 'sanitize_title' )
			->once()
			->with( 'Mein Formular' )
			->andReturn( 'mein-formular' );

		// ensure_unique_slug — unique.
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		$key_manager = $this->make_insert_key_manager();

		$this->wpdb->shouldReceive( 'insert' )->once()->andReturn( 1 );
		$this->wpdb->insert_id = 1;

		$form->save( $key_manager );

		$this->assertSame( 'mein-formular', $form->slug );
	}

	// ------------------------------------------------------------------
	// save — slug uniqueness with counter suffix
	// ------------------------------------------------------------------

	public function test_insert_appends_suffix_for_duplicate_slug(): void {
		$form        = new Form();
		$form->title = 'Kontakt';

		Functions\when( 'sanitize_title' )->justReturn( 'kontakt' );

		// First call: slug 'kontakt' is taken (returns existing id).
		// Second call: slug 'kontakt-2' is free (returns null).
		$this->wpdb->shouldReceive( 'get_var' )
			->andReturn( '5', null );

		$key_manager = $this->make_insert_key_manager();

		$this->wpdb->shouldReceive( 'insert' )->once()->andReturn( 1 );
		$this->wpdb->insert_id = 3;

		$form->save( $key_manager );

		$this->assertSame( 'kontakt-2', $form->slug );
	}

	// ------------------------------------------------------------------
	// save — update (consent text unchanged)
	// ------------------------------------------------------------------

	public function test_update_keeps_consent_version_when_text_unchanged(): void {
		$form                  = new Form();
		$form->id              = 5;
		$form->title           = 'Updated';
		$form->slug            = 'updated';
		$form->consent_text    = 'Original consent.';
		$form->consent_version = 3;

		// Direct DB read for consent comparison.
		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )
			->once()
			->andReturn( [
				'consent_text'    => 'Original consent.',
				'consent_version' => '3',
				'deletion_pending' => '0',
			] );

		$this->wpdb->shouldReceive( 'update' )->once()->andReturn( 1 );

		Functions\expect( 'delete_transient' )
			->once()
			->with( 'dsgvo_form_5' );

		$id = $form->save();

		$this->assertSame( 5, $id );
		$this->assertSame( 3, $form->consent_version );
	}

	// ------------------------------------------------------------------
	// save — update with consent version auto-increment (LEGAL-TEMPLATE-06)
	// ------------------------------------------------------------------

	public function test_update_increments_consent_version_on_text_change(): void {
		$form               = new Form();
		$form->id           = 5;
		$form->title        = 'Updated';
		$form->slug         = 'updated';
		$form->consent_text = 'Neuer Einwilligungstext.';

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )
			->once()
			->andReturn( [
				'consent_text'    => 'Alter Einwilligungstext.',
				'consent_version' => '2',
				'deletion_pending' => '0',
			] );

		$this->wpdb->shouldReceive( 'update' )->once()->andReturn( 1 );

		Functions\when( 'delete_transient' )->justReturn( true );

		$form->save();

		$this->assertSame( 3, $form->consent_version );
	}

	// ------------------------------------------------------------------
	// save — update with no existing row (new consent — edge case)
	// ------------------------------------------------------------------

	public function test_update_fails_closed_when_existing_form_cannot_be_read(): void {
		$form               = new Form();
		$form->id           = 99;
		$form->title        = 'Ghost';
		$form->slug         = 'ghost';
		$form->consent_text = 'Text';

		$this->wpdb->shouldReceive( 'prepare' )->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn( null );
		$this->wpdb->shouldNotReceive( 'update' );

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'Could not read the form before update.' );

		$form->save();
	}

	// ------------------------------------------------------------------
	// delete
	// ------------------------------------------------------------------

	public function test_delete_rejects_invalid_id_without_database_access(): void {
		$this->wpdb->shouldNotReceive( 'get_row' );
		$this->wpdb->shouldNotReceive( 'delete' );

		$this->assertFalse( Form::delete( 0 ) );
	}

	public function test_delete_denies_non_admin_before_reading_form_or_mutating_database(): void {
		Functions\when( 'get_current_user_id' )->justReturn( 10 );
		Functions\when( 'user_can' )->justReturn( false );
		$this->wpdb->shouldNotReceive( 'get_row' );
		$this->wpdb->shouldNotReceive( 'delete' );

		$this->assertFalse( Form::delete( 10 ) );
	}

	// ------------------------------------------------------------------
	// invalidate_cache
	// ------------------------------------------------------------------

	public function test_invalidate_cache_deletes_transient(): void {
		Functions\expect( 'delete_transient' )
			->once()
			->with( 'dsgvo_form_42' );

		Form::invalidate_cache( 42 );
	}

	// ------------------------------------------------------------------
	// from_row — property mapping
	// ------------------------------------------------------------------

	public function test_find_maps_all_properties_from_db_row(): void {
		Functions\expect( 'get_transient' )->once()->andReturn( false );

		$row = $this->make_row( [
			'is_active'       => '0',
			'retention_days'  => '365',
			'consent_version' => '5',
		] );

		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn( $row );

		Functions\when( 'set_transient' )->justReturn( true );

		$form = Form::find( 1 );

		$this->assertFalse( $form->is_active );
		$this->assertSame( 365, $form->retention_days );
		$this->assertSame( 5, $form->consent_version );
		$this->assertSame( 'Beschreibung', $form->description );
		$this->assertSame( 'Danke', $form->success_message );
		$this->assertSame( 'Neue Anfrage', $form->email_subject );
		$this->assertSame( '{{name}}', $form->email_template );
		$this->assertSame( 'enc_dek_data', $form->encrypted_dek );
		$this->assertSame( 'iv_data', $form->dek_iv );
		$this->assertSame( 'Kontaktaufnahme', $form->purpose );
		$this->assertSame( 'Ich stimme zu.', $form->consent_text );
		$this->assertSame( '2026-01-01 00:00:00', $form->created_at );
	}

	public function test_find_maps_deletion_pending_and_defaults_legacy_rows_to_false(): void {
		Functions\when( 'get_transient' )->justReturn( false );
		$this->wpdb->shouldReceive( 'prepare' )->twice()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->twice()->andReturn(
			$this->make_row( array( 'deletion_pending' => '1' ) ),
			$this->make_row()
		);
		Functions\when( 'set_transient' )->justReturn( true );

		$pending = Form::find( 11 );
		$legacy  = Form::find( 12 );

		$this->assertTrue( $pending->deletion_pending );
		$this->assertFalse( $legacy->deletion_pending );
	}

	// ------------------------------------------------------------------
	// locale_override — from_row mapping (LEGAL-I18N-04)
	// ------------------------------------------------------------------

	public function test_find_maps_locale_override_from_db_row(): void {
		Functions\expect( 'get_transient' )->once()->andReturn( false );

		$row = $this->make_row( [ 'locale_override' => 'fr_FR' ] );

		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn( $row );

		Functions\when( 'set_transient' )->justReturn( true );

		$form = Form::find( 1 );

		$this->assertSame( 'fr_FR', $form->locale_override );
	}

	public function test_find_maps_null_locale_override_from_db_row(): void {
		Functions\expect( 'get_transient' )->once()->andReturn( false );

		$row = $this->make_row( [ 'locale_override' => null ] );

		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn( $row );

		Functions\when( 'set_transient' )->justReturn( true );

		$form = Form::find( 1 );

		$this->assertNull( $form->locale_override );
	}

	public function test_locale_override_defaults_to_null_when_missing_from_row(): void {
		Functions\expect( 'get_transient' )->once()->andReturn( false );

		// Row without locale_override key — from_row handles with default null.
		$row = $this->make_row();

		$this->wpdb->shouldReceive( 'prepare' )->once()->andReturn( 'SQL' );
		$this->wpdb->shouldReceive( 'get_row' )->once()->andReturn( $row );

		Functions\when( 'set_transient' )->justReturn( true );

		$form = Form::find( 1 );

		$this->assertNull( $form->locale_override );
	}

	// ------------------------------------------------------------------
	// validate — locale_override (LEGAL-I18N-04)
	// ------------------------------------------------------------------

	public function test_validate_accepts_null_locale_override(): void {
		$form                  = new Form();
		$form->title           = 'No Override';
		$form->locale_override = null;

		Functions\when( 'sanitize_title' )->returnArg();
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		// Should pass locale_override validation but fail at KeyManager check.
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'KeyManager is required' );

		$form->save();
	}

	public function test_validate_accepts_valid_locale_override(): void {
		$form                  = new Form();
		$form->title           = 'French Override';
		$form->locale_override = 'fr_FR';

		Functions\when( 'sanitize_title' )->returnArg();
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		// Should pass locale_override validation but fail at KeyManager check.
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'KeyManager is required' );

		$form->save();
	}

	public function test_validate_rejects_unsupported_locale_override(): void {
		$form                  = new Form();
		$form->title           = 'Bad Override';
		$form->locale_override = 'ja_JP';

		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'Locale override "ja_JP" is not in the supported locales list' );

		$form->save();
	}

	public function test_validate_accepts_empty_string_locale_override_as_no_override(): void {
		$form                  = new Form();
		$form->title           = 'Empty Override';
		$form->locale_override = '';

		Functions\when( 'sanitize_title' )->returnArg();
		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		// Empty string is treated same as null — no locale validation.
		$this->expectException( \RuntimeException::class );
		$this->expectExceptionMessage( 'KeyManager is required' );

		$form->save();
	}

	// ------------------------------------------------------------------
	// save — locale_override included in insert data
	// ------------------------------------------------------------------

	public function test_insert_includes_locale_override_in_data(): void {
		$form                  = new Form();
		$form->title           = 'With Override';
		$form->locale_override = 'es_ES';

		Functions\when( 'sanitize_title' )->returnArg();

		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		$key_manager = $this->make_insert_key_manager();

		$inserted_data = null;
		$this->wpdb->shouldReceive( 'insert' )
			->once()
			->andReturnUsing(
				function ( string $table, array $data ) use ( &$inserted_data ): int {
					$inserted_data = $data;
					return 1;
				}
			);
		$this->wpdb->insert_id = 8;

		$form->save( $key_manager );

		$this->assertArrayHasKey( 'locale_override', $inserted_data );
		$this->assertSame( 'es_ES', $inserted_data['locale_override'] );
	}

	public function test_insert_excludes_locale_override_when_null(): void {
		$form                  = new Form();
		$form->title           = 'No Override';
		$form->locale_override = null;

		Functions\when( 'sanitize_title' )->returnArg();

		$this->wpdb->shouldReceive( 'get_var' )->andReturn( null );

		$key_manager = $this->make_insert_key_manager();

		$inserted_data = null;
		$this->wpdb->shouldReceive( 'insert' )
			->once()
			->andReturnUsing(
				function ( string $table, array $data ) use ( &$inserted_data ): int {
					$inserted_data = $data;
					return 1;
				}
			);
		$this->wpdb->insert_id = 9;

		$form->save( $key_manager );

		// locale_override is excluded from INSERT when null (MySQL NULL handling).
		$this->assertArrayNotHasKey( 'locale_override', $inserted_data );
	}
}
