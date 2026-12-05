import { Router } from 'express';
import { pool, redisClient, isDatabaseDegraded } from '../config/database';
import { getCacheStats } from '../services/cache';
import { getAllFeedHealth } from '../services/feedHealthService';
import { systemState } from '../services/systemState';

const router = Router();

const HEALTH_TIMEOUT_MS = 3_000;
const VERSION = '1.0.0' as const;

type ConnectionStatus = 'connected' | 'disconnected' | 'reconnecting';
type FeedHealth = 'healthy' | 'circuit_open' | 'disabled';
type HealthStatus = 'ok' | 'degraded';

const withTimeout = async <T>(promise: Promise<T>, timeoutMs: number): Promise<T> => {
  let timeoutId: NodeJS.Timeout | null = null;

  const timeoutPromise = new Promise<T>((_resolve, reject) => {
    timeoutId = setTimeout(() => {
      reject(new Error('timeout'));
    }, timeoutMs);
  });

  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    if (timeoutId) {
      clearTimeout(timeoutId);
    }
  }
};

const checkDb = async (): Promise<ConnectionStatus> => {
  // If the DB recovery loop is running we know it's down — no need to probe
  if (isDatabaseDegraded()) return 'reconnecting';
  try {
    await withTimeout(pool.query('SELECT 1'), HEALTH_TIMEOUT_MS);
    return 'connected';
  } catch {
    return 'disconnected';
  }
};

const checkRedis = async (): Promise<ConnectionStatus> => {
  try {
    await withTimeout(redisClient.ping(), HEALTH_TIMEOUT_MS);
    return 'connected';
  } catch {
    return 'disconnected';
  }
};

const isFeedDisabled = (envValue: string | undefined): boolean =>
  envValue?.toLowerCase() === 'false';

const FEEDS = [
  { label: 'VirusTotal', feedName: 'VirusTotal', enabledEnv: 'FEED_VIRUSTOTAL_ENABLED', keyEnv: 'VIRUSTOTAL_API_KEY' },
  { label: 'AbuseIPDB', feedName: 'AbuseIPDB', enabledEnv: 'FEED_ABUSEIPDB_ENABLED', keyEnv: 'ABUSEIPDB_API_KEY' },
  { label: 'Shodan', feedName: 'Shodan', enabledEnv: 'FEED_SHODAN_ENABLED', keyEnv: 'SHODAN_API_KEY' },
  { label: 'IPInfo', feedName: 'IPInfo', enabledEnv: 'FEED_IPINFO_ENABLED', keyEnv: 'IPINFO_API_KEY' },
  { label: 'AbstractEmail', feedName: 'AbstractEmail', enabledEnv: 'FEED_ABSTRACTEMAIL_ENABLED', keyEnv: 'ABSTRACT_EMAIL_API_KEY' }
] as const;

// A feed with no API key is skipped at query time, so it is not "healthy".
const isFeedOff = (feed: (typeof FEEDS)[number]): boolean =>
  isFeedDisabled(process.env[feed.enabledEnv]) || !process.env[feed.keyEnv];

const getFeedHealth = async (
  feed: (typeof FEEDS)[number],
  redisConnected: boolean
): Promise<FeedHealth> => {
  if (isFeedOff(feed)) {
    return 'disabled';
  }

  if (!redisConnected) {
    return 'healthy';
  }

  try {
    const value = await withTimeout(
      redisClient.get(`tip:cb:${feed.feedName}`),
      HEALTH_TIMEOUT_MS
    );

    return value === 'OPEN' ? 'circuit_open' : 'healthy';
  } catch {
    return 'healthy';
  }
};

router.get('/', async (_req, res) => {
  try {
    const [db, redisStatus] = await Promise.all([checkDb(), checkRedis()]);
    const redisConnected = redisStatus === 'connected';

    const [feedEntries, cacheStats, feedHealth] = await Promise.all([
      Promise.all(
        FEEDS.map(async (feed) => [feed.label, await getFeedHealth(feed, redisConnected)] as const)
      ),
      redisConnected ? getCacheStats().catch(() => null) : Promise.resolve(null),
      redisConnected ? getAllFeedHealth().catch(() => null) : Promise.resolve(null),
    ]);

    const feeds = Object.fromEntries(feedEntries) as Record<string, FeedHealth>;

    const overallStatus = systemState.getOverallStatus();
    const status: HealthStatus = overallStatus === 'healthy' ? 'ok' : 'degraded';

    res.status(200).json({
      status,
      overall: overallStatus,
      uptime: Math.round(process.uptime()),
      timestamp: new Date().toISOString(),
      db,
      redis: redisStatus,
      feeds: {
        VirusTotal:    feeds.VirusTotal    ?? 'healthy',
        AbuseIPDB:     feeds.AbuseIPDB     ?? 'healthy',
        Shodan:        feeds.Shodan        ?? 'healthy',
        IPInfo:        feeds.IPInfo        ?? 'healthy',
        AbstractEmail: feeds.AbstractEmail ?? 'healthy',
      },
      cache:      cacheStats ?? { hits: 0, misses: 0, errors: 0, bgRefreshes: 0, hitRate: 0 },
      feedHealth: feedHealth ?? {},
      version:    VERSION,
    });
  } catch {
    const fallbackFeeds: Record<string, FeedHealth> = Object.fromEntries(
      FEEDS.map((feed) => [feed.label, isFeedOff(feed) ? 'disabled' : 'healthy'])
    );

    res.status(200).json({
      status: 'degraded',
      uptime: Math.round(process.uptime()),
      timestamp: new Date().toISOString(),
      db: 'disconnected',
      redis: 'disconnected',
      feeds: fallbackFeeds,
      version: VERSION
    });
  }
});

export default router;