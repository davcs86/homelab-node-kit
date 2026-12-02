<script lang="ts">
	import { Button, PageHeader } from '../../src/lib/index.js';
</script>

<PageHeader title="Reports" description="Every report">
	{#snippet actions()}
		<Button>New report</Button>
	{/snippet}
</PageHeader>
