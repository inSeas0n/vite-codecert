declare module 'picomatch' {
  export interface PicomatchOptions {
    matchBase?: boolean
    nocase?: boolean
    dot?: boolean
  }
  export default function picomatch(
    globs: string | readonly string[],
    options?: PicomatchOptions,
  ): (input: string) => boolean
}
