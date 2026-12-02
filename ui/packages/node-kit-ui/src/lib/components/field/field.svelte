<script lang="ts" module>
	/** Attributes the control inside a Field spreads, so the label, hint and error reach it. */
	export type FieldControl = {
		id: string;
		'aria-describedby': string | undefined;
		'aria-invalid': 'true' | undefined;
	};
</script>

<script lang="ts">
	import type { Snippet } from 'svelte';
	import { cn } from '../../utils.js';
	import { Label } from '../label/index.js';

	let {
		label,
		hint,
		error,
		id: givenId,
		class: className,
		children
	}: {
		label: string;
		hint?: string;
		error?: string;
		id?: string;
		class?: string;
		children: Snippet<[FieldControl]>;
	} = $props();

	const uid = $props.id();
	const id = $derived(givenId ?? uid);
	const hintId = $derived(`${id}-hint`);
	const errorId = $derived(`${id}-error`);
	const control = $derived<FieldControl>({
		id,
		'aria-describedby':
			[hint ? hintId : '', error ? errorId : ''].filter(Boolean).join(' ') || undefined,
		'aria-invalid': error ? 'true' : undefined
	});
</script>

<div data-slot="field" class={cn('flex flex-col gap-2', className)}>
	<Label for={id}>{label}</Label>
	{@render children(control)}
	{#if hint}
		<p id={hintId} class="text-sm text-muted-foreground">{hint}</p>
	{/if}
	<p id={errorId} aria-live="polite" class="text-sm text-destructive empty:hidden">{error ?? ''}</p>
</div>
