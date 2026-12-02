<script lang="ts">
	import { Table } from '../../src/lib/index.js';
</script>

<Table.Root label="Fruit">
	<Table.Caption>Fruit in stock</Table.Caption>
	<Table.Header>
		<Table.Row>
			<Table.Head>Name</Table.Head>
			<Table.Head>Count</Table.Head>
		</Table.Row>
	</Table.Header>
	<Table.Body>
		<Table.Row>
			<Table.Cell>Apple</Table.Cell>
			<Table.Cell>3</Table.Cell>
		</Table.Row>
	</Table.Body>
</Table.Root>
