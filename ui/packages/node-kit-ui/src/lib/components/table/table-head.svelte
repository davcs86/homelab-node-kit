<script lang="ts">
	import type { HTMLThAttributes } from 'svelte/elements';
	import { cn, type WithElementRef } from '../../utils.js';

	let {
		ref = $bindable(null),
		class: className,
		children,
		...restProps
	}: WithElementRef<HTMLThAttributes> = $props();
</script>

<th
	bind:this={ref}
	scope="col"
	data-slot="table-head"
	class={cn(
		'h-10 px-3 text-left align-middle font-medium whitespace-nowrap text-muted-foreground',
		className
	)}
	{...restProps}
>
	{@render children?.()}
</th>
