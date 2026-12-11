// Replaces the project-owned jest.config.js and removed wp-scripts Jest defaults.
import react from '@vitejs/plugin-react-swc';
import { defineConfig } from 'vitest/config';
import { fileURLToPath } from 'node:url';

const serverSideRenderMock = fileURLToPath(
	new URL(
		'./src/block/test/__mocks__/@wordpress/server-side-render.js',
		import.meta.url
	)
);
const styleMock = fileURLToPath(
	new URL( './src/block/test/__mocks__/style-mock.js', import.meta.url )
);

export default defineConfig( {
	plugins: [ react() ],
	resolve: {
		alias: [
			{
				find: '@wordpress/server-side-render',
				replacement: serverSideRenderMock,
			},
			{ find: './frontend.scss', replacement: styleMock },
			{ find: /\.(scss|css)(\?.*)?$/, replacement: styleMock },
		],
	},
	test: {
		environment: 'jsdom',
		globals: false,
		server: {
			deps: {
				inline: [
					'@wordpress/api-fetch',
					'@wordpress/block-editor',
					'@wordpress/blocks',
					'@wordpress/components',
					'@wordpress/element',
					'@wordpress/i18n',
				],
			},
		},
		setupFiles: [ './vitest.setup.js' ],
		coverage: {
			provider: 'v8',
			reporter: [ 'text', 'lcov' ],
			reportsDirectory: 'coverage',
			include: [
				'src/block/**/*.{js,jsx}',
				'src/frontend/form-handler.js',
			],
			exclude: [ '**/test/**', '**/*.test.*' ],
		},
	},
} );
