<script lang="ts">
	import { Alert } from '../../src/lib/index.js';

	let { variant }: { variant?: Alert.AlertVariant } = $props();
</script>

<Alert.Root {variant}>
	<Alert.Title>Heads up</Alert.Title>
	<Alert.Description>Something happened.</Alert.Description>
</Alert.Root>
