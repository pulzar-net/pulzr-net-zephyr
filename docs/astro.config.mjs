// The pulzr-net-zephyr docs: Starlight with the shared Pulzr theme
// (github.com/pulzar-net/docs-theme). Pages are in src/content/docs, written
// from the README. Built and published by .github/workflows/docs.yml.
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { pulzarPlugins } from '@pulzr/docs-theme';
import sidebar from './sidebar.mjs';

export default defineConfig({
	site: 'https://oss.pulzr.net',
	base: '/pulzr-net-zephyr',
	build: { format: 'file' },
	integrations: [
		starlight({
			title: 'pulzr-net-zephyr',
			description: 'A Zephyr module that makes an application a Pulzr Net IP device over MQTT 5.',
			plugins: pulzarPlugins({ project: 'pulzr-net-zephyr' }),
			sidebar,
		}),
	],
});
