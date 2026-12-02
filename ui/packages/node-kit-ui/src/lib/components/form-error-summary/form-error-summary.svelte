<script lang="ts" module>
	/** One error; `field` is the id of the control it belongs to, if any. */
	export type FormError = { field?: string; message: string };
</script>

<script lang="ts">
	import { cn } from '../../utils.js';

	let {
		errors,
		title = 'There is a problem',
		class: className
	}: { errors: FormError[]; title?: string; class?: string } = $props();

	const uid = $props.id();
	const titleId = `${uid}-title`;
	let ref = $state<HTMLElement | null>(null);

	$effect(() => {
		if (errors.length > 0) ref?.focus();
	});
</script>

{#if errors.length > 0}
	<div
		bind:this={ref}
		data-slot="form-error-summary"
		role="alert"
		tabindex="-1"
		aria-labelledby={titleId}
		class={cn('rounded-lg border border-destructive bg-background p-4 text-sm', className)}
	>
		<h2 id={titleId} class="font-heading text-destructive">{title}</h2>
		<ul class="mt-2 list-disc pl-5">
			{#each errors as error, i (i)}
				<li>
					{#if error.field}
						<a class="text-destructive underline underline-offset-4" href="#{error.field}">
							{error.message}
						</a>
					{:else}
						<span class="text-destructive">{error.message}</span>
					{/if}
				</li>
			{/each}
		</ul>
	</div>
{/if}
