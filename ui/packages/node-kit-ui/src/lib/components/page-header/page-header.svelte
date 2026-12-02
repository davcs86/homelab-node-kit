<script lang="ts">
	import type { Snippet } from 'svelte';
	import { cn } from '../../utils.js';

	let {
		title,
		description,
		actions,
		class: className
	}: { title: string; description?: string; actions?: Snippet; class?: string } = $props();
</script>

<header
	data-slot="page-header"
	class={cn('flex flex-wrap items-end justify-between gap-4 pb-6', className)}
>
	<div class="flex min-w-0 flex-col gap-1">
		<h1 class="text-2xl leading-tight font-heading">{title}</h1>
		{#if description}
			<p class="text-sm text-muted-foreground">{description}</p>
		{/if}
	</div>
	{#if actions}
		<div class="flex flex-wrap gap-2">{@render actions()}</div>
	{/if}
</header>
