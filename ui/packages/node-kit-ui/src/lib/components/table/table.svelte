<script lang="ts">
	import type { HTMLTableAttributes } from 'svelte/elements';
	import { cn, type WithElementRef } from '../../utils.js';

	let {
		ref = $bindable(null),
		class: className,
		label,
		children,
		...restProps
	}: WithElementRef<HTMLTableAttributes> & {
		/** Names the scrolling container, which takes focus so a keyboard can scroll it. */
		label: string;
	} = $props();
</script>

<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
<!-- A scrolling region must take focus so a keyboard can scroll it (WCAG 2.1.1). -->
<div
	data-slot="table-container"
	role="region"
	aria-label={label}
	tabindex="0"
	class="relative w-full overflow-x-auto rounded-lg focus-visible:ring-3 focus-visible:ring-ring/50"
>
	<table
		bind:this={ref}
		data-slot="table"
		class={cn('w-full caption-bottom text-sm', className)}
		{...restProps}
	>
		{@render children?.()}
	</table>
</div>
