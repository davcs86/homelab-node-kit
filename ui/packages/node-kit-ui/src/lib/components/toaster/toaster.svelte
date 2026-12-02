<script lang="ts">
	import { Toaster as Sonner, type ToasterProps } from 'svelte-sonner';

	let { ...restProps }: ToasterProps = $props();
</script>

<Sonner
	position="bottom-center"
	class="toaster group"
	toastOptions={{
		unstyled: true,
		classes: {
			toast:
				'flex w-full items-center gap-3 rounded-xl border bg-popover px-4 py-3 text-sm text-popover-foreground',
			title: 'font-medium',
			description: 'text-muted-foreground',
			error: 'border-destructive text-destructive',
			actionButton:
				'ml-auto min-h-11 rounded-lg bg-primary px-3 font-medium text-primary-foreground',
			cancelButton: 'min-h-11 rounded-lg bg-secondary px-3 font-medium text-secondary-foreground'
		}
	}}
	{...restProps}
/>
