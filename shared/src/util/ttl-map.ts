export interface TtlMapOptions {
    /** How long an entry lives. */
    ttlMs: number;
    /**
     * When `true`, a successful `get()`/`getOrCreate()` pushes the entry's deadline
     * back out, turning the TTL into an idle timeout rather than an absolute one.
     */
    sliding?: boolean;
    /** How often to scan for expired entries. Defaults to `ttlMs`. */
    sweepIntervalMs?: number;
}

/**
 * A `Map` whose entries expire, so the in-memory state these examples keep (per-user
 * auth providers, pending logins, cached token exchanges) can't grow without bound.
 *
 * Expiry is enforced both lazily on read and by a periodic sweep: the sweep alone
 * would let a read land between two sweeps, and lazy expiry alone would retain a key
 * that's never read again forever.
 */
export class TtlMap<V> {
    private readonly entries = new Map<string, { value: V; expiresAt: number }>();
    private readonly ttlMs: number;
    private readonly sliding: boolean;

    constructor(options: TtlMapOptions) {
        this.ttlMs = options.ttlMs;
        this.sliding = options.sliding ?? false;
        const timer = setInterval(() => this.sweep(), options.sweepIntervalMs ?? options.ttlMs);
        // Housekeeping should never be the reason the process stays alive.
        timer.unref();
    }

    get(key: string): V | undefined {
        const entry = this.entries.get(key);
        if (!entry) {
            return undefined;
        }
        if (entry.expiresAt <= Date.now()) {
            this.entries.delete(key);
            return undefined;
        }
        if (this.sliding) {
            entry.expiresAt = Date.now() + this.ttlMs;
        }
        return entry.value;
    }

    set(key: string, value: V): void {
        this.entries.set(key, { value, expiresAt: Date.now() + this.ttlMs });
    }

    /** Returns the live value for `key`, creating (and storing) one via `factory` if there isn't one. */
    getOrCreate(key: string, factory: (key: string) => V): V {
        const existing = this.get(key);
        if (existing !== undefined) {
            return existing;
        }
        const created = factory(key);
        this.set(key, created);
        return created;
    }

    delete(key: string): void {
        this.entries.delete(key);
    }

    private sweep(): void {
        const now = Date.now();
        for (const [key, entry] of this.entries) {
            if (entry.expiresAt <= now) {
                this.entries.delete(key);
            }
        }
    }
}
