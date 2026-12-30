namespace VpsVpnApp.Core;

// What happens when the core exits on its own. The old path retried once, at once, and gave up:
// on 2026-09-18 the core exited at 11:18:26, the immediate restart failed a second later, and the
// tunnel stayed down. A restart now waits a little first (the old TUN adapter and ports need to
// be released) and tries up to three times; a core that keeps dying is left stopped.
public sealed class CoreRestartPolicy
{
    public static readonly TimeSpan[] Delays = [TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(15)];
    public const int MaxExits = 3;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(10);
    private readonly Queue<DateTime> _exits = new();

    // Records an unexpected exit; false once more than MaxExits of them fall within Window. An
    // exit after hours of use is recovered like the first.
    public bool Allow(DateTime now)
    {
        while (_exits.Count > 0 && now - _exits.Peek() >= Window) _exits.Dequeue();
        _exits.Enqueue(now);
        return _exits.Count <= MaxExits;
    }

    public void Reset() => _exits.Clear();

    // Waits before each attempt; stops as soon as the tunnel is no longer wanted.
    public static async Task<bool> RetryAsync(Func<int, Task<bool>> attempt, Func<bool> wanted, Func<TimeSpan, Task>? delay = null)
    {
        delay ??= span => Task.Delay(span);
        for (var i = 0; i < Delays.Length; i++)
        {
            await delay(Delays[i]);
            if (!wanted()) return false;
            if (await attempt(i + 1)) return true;
        }
        return false;
    }
}
