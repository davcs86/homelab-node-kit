<script lang="ts">
	import { Button, Dialog, buttonVariants } from '../../src/lib/index.js';
</script>

<Dialog.Root>
	<Dialog.Trigger class={buttonVariants()}>Open</Dialog.Trigger>
	<Dialog.Content>
		<Dialog.Header>
			<Dialog.Title>Settings</Dialog.Title>
			<Dialog.Description>Change your settings.</Dialog.Description>
		</Dialog.Header>
		<Dialog.Footer>
			<Button>Save</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
