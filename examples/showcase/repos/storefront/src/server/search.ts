// Product search: the server keeps the index in step with the catalogue.
import { algoliasearch } from "algoliasearch";

const client = algoliasearch(process.env.ALGOLIA_APP_ID!, process.env.ALGOLIA_ADMIN_KEY!);

export async function reindex(products: Array<{ objectID: string; title: string }>) {
  await client.saveObjects({ indexName: "products", objects: products });
}
