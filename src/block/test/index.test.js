/**
 * Tests for block registration (index.js).
 *
 * @package
 */

import { describe, expect, it, vi } from 'vitest';
import metadata from '../block.json';

const { registerBlockTypeMock } = vi.hoisted( () => ( {
	registerBlockTypeMock: vi.fn(),
} ) );

// Mock all heavy WordPress packages to avoid ESM import issues.
vi.mock( '@wordpress/blocks', () => ( {
	registerBlockType: registerBlockTypeMock,
} ) );

vi.mock( '@wordpress/block-editor', () => ( {
	useBlockProps: () => ( {} ),
	InspectorControls: ( { children } ) => children,
} ) );

vi.mock( '@wordpress/components', () => ( {
	PanelBody: ( { children } ) => children,
	SelectControl: () => null,
	Placeholder: () => null,
	Spinner: () => null,
	ExternalLink: ( { children } ) => children,
} ) );

vi.mock( '@wordpress/element', () => ( {
	useEffect: vi.fn(),
	useState: vi.fn( ( init ) => [ init, vi.fn() ] ),
} ) );

vi.mock( '@wordpress/api-fetch', () => ( { default: vi.fn() } ) );

vi.mock( '@wordpress/i18n', () => ( {
	__: ( str ) => str,
} ) );

describe( 'Block registration', () => {
	it( 'calls registerBlockType with block.json metadata', async () => {
		vi.resetModules();
		await import( '../index.js?block-registration-test' );
		expect( registerBlockTypeMock ).toHaveBeenCalledTimes( 1 );
		expect( registerBlockTypeMock ).toHaveBeenCalledWith(
			metadata,
			expect.objectContaining( {
				edit: expect.any( Function ),
				save: expect.any( Function ),
			} )
		);
	} );

	it( 'uses correct block name from block.json', () => {
		expect( metadata.name ).toBe( 'dsgvo-form/form' );
	} );

	it( 'block.json has formId attribute with default 0', () => {
		expect( metadata.attributes.formId ).toEqual( {
			type: 'number',
			default: 0,
		} );
	} );

	it( 'block.json supports wide and full alignment', () => {
		expect( metadata.supports.align ).toEqual( [ 'wide', 'full' ] );
	} );

	it( 'block.json disables raw HTML', () => {
		expect( metadata.supports.html ).toBe( false );
	} );
} );
