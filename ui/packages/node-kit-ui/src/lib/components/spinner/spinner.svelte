<script lang="ts">
	import Loader2Icon from '@lucide/svelte/icons/loader-circle';
	import { cn } from '../../utils.js';

	let { label = 'Loading', class: className }: { label?: string; class?: string } = $props();
</script>

<span data-slot="spinner" role="status" class={cn('inline-flex items-center', className)}>
	<Loader2Icon aria-hidden="true" class="size-4 animate-spin" />
	<span class="sr-only">{label}</span>
</span>
