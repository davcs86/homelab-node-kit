<script lang="ts">
	import { Field, Input } from '../../src/lib/index.js';

	let { hint, error }: { hint?: string; error?: string } = $props();
</script>

<Field label="Email" {hint} {error}>
	{#snippet children(control)}
		<Input {...control} type="email" />
	{/snippet}
</Field>
