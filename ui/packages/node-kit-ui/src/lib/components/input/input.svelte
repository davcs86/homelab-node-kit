<script lang="ts">
	import type { HTMLInputAttributes, HTMLInputTypeAttribute } from 'svelte/elements';
	import { cn, type WithElementRef } from '../../utils.js';

	type Props = WithElementRef<
		Omit<HTMLInputAttributes, 'type'> & { type?: Exclude<HTMLInputTypeAttribute, 'file'> },
		HTMLInputElement
	>;

	let {
		ref = $bindable(null),
		value = $bindable(),
		type,
		class: className,
		...restProps
	}: Props = $props();
</script>

<input
	bind:this={ref}
	data-slot="input"
	class={cn(
		'h-(--control-height) w-full min-w-0 rounded-lg border border-input bg-background px-3 text-base text-foreground placeholder:text-muted-foreground disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20',
		className
	)}
	{type}
	bind:value
	{...restProps}
/>
