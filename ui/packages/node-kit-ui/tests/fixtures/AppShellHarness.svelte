<script lang="ts">
	import { AppShell } from '../../src/lib/index.js';

	let { user = null, onSignOut }: { user?: { username: string } | null; onSignOut?: () => void } =
		$props();
</script>

<AppShell appName="Reports" {user} {onSignOut}>
	{#snippet nav()}
		<a href="/reports">Reports</a>
	{/snippet}
	<p>Page body</p>
</AppShell>
