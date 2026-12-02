<script lang="ts">
	import { Input, Label } from '../../src/lib/index.js';

	let { invalid = false, disabled = false }: { invalid?: boolean; disabled?: boolean } = $props();
	let value = $state('first');
</script>

<Label for="name">Name</Label>
<Input id="name" bind:value aria-invalid={invalid ? 'true' : undefined} {disabled} />
<output>{value}</output>
