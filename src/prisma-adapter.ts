import { PrismaPg } from '@prisma/adapter-pg';

export function createPostgresAdapter(
  connectionString: string | undefined,
): PrismaPg {
  if (!connectionString) {
    throw new Error('A PostgreSQL connection URL is required');
  }
  const schema =
    new URL(connectionString).searchParams.get('schema') || undefined;
  // pg starts each pooled connection with these options, including transaction connections.
  if (schema) {
    const url = new URL(connectionString);
    const options =
      url.searchParams.get('options') || process.env.PGOPTIONS || '';
    // Quote one SQL identifier, then escape whitespace and backslashes for PostgreSQL's option parser.
    const identifier = '"' + schema.replace(/"/g, '""') + '"';
    const searchPath = identifier.replace(/[\\\s]/g, '\\$&');
    url.searchParams.set(
      'options',
      [options, '-c search_path=' + searchPath].filter(Boolean).join(' '),
    );
    connectionString = url.toString();
  }
  return new PrismaPg({ connectionString }, { schema });
}
