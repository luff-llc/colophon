export function startProxy(upstreamPort: number, options?: { hostname?: string }): {
  port: number;
  controlPort: number;
  stop(): Promise<void>;
};
