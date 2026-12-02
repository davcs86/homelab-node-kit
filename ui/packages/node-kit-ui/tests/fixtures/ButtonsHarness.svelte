<script lang="ts">
	import { Button } from '../../src/lib/index.js';

	let { onclick, disabled = false }: { onclick?: () => void; disabled?: boolean } = $props();
</script>

<Button {onclick} {disabled}>Primary</Button>
<Button variant="secondary">Secondary</Button>
<Button variant="outline">Outline</Button>
<Button variant="ghost">Ghost</Button>
<Button variant="destructive">Delete</Button>
<Button href="/docs" {disabled}>Docs</Button>
