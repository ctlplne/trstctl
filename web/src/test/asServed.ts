/** A mocked answer as the transport hands over a signed document: with the server's text. */
export function asServed<T extends object>(answer: T): T & { received: string } {
  return { ...answer, received: JSON.stringify(answer) };
}
