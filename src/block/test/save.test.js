/**
 * Tests for Save component.
 *
 * @package
 */

import { describe, expect, it } from 'vitest';
import Save from '../save';

describe( 'Save component', () => {
	it( 'returns null (dynamic server-side block)', () => {
		expect( Save() ).toBeNull();
	} );
} );
