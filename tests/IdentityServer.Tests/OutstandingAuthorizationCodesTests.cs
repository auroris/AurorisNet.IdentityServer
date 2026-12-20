namespace IdentityServer.Tests;

public sealed class OutstandingAuthorizationCodesTests
{
    [Fact]
    public void OnlyOneCallerCanConsumeAnOutstandingEntry()
    {
        using var codes = new OutstandingAuthorizationCodes(TimeProvider.System);
        using var otherIssuer = new OutstandingAuthorizationCodes(TimeProvider.System);
        Assert.True(codes.TryAdd("sample", DateTimeOffset.UtcNow.AddMinutes(5)));
        Assert.False(otherIssuer.TryRedeem("sample"));

        int successes = 0;
        Parallel.For(0, 32, _ =>
        {
            if (codes.TryRedeem("sample")) Interlocked.Increment(ref successes);
        });
        Assert.Equal(1, successes);
    }

    [Fact]
    public void ExpiryIsEnforcedBetweenSweepsAndCleanupKeepsLiveEntries()
    {
        using var codes = new OutstandingAuthorizationCodes(TimeProvider.System);
        var past = DateTimeOffset.UtcNow.AddMinutes(-5);
        var future = DateTimeOffset.UtcNow.AddMinutes(5);
        Assert.True(codes.TryAdd("expired", past));
        Assert.False(codes.TryRedeem("expired"));

        Assert.True(codes.TryAdd("abandoned", past));
        Assert.True(codes.TryAdd("active", future));
        codes.RemoveExpired();
        Assert.True(codes.TryAdd("abandoned", future));
        Assert.True(codes.TryRedeem("active"));
    }

    [Fact]
    public void ExpiryBoundary_IsInclusive()
    {
        var clock = new ManualClock();
        using var codes = new OutstandingAuthorizationCodes(clock);
        var expiry = clock.GetUtcNow().AddMinutes(5);
        Assert.True(codes.TryAdd("on-time", expiry));
        Assert.True(codes.TryAdd("late", expiry));

        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(codes.TryRedeem("on-time"));

        clock.Advance(TimeSpan.FromTicks(1));
        Assert.False(codes.TryRedeem("late"));
    }

    [Fact]
    public void SweepTimer_RemovesExpiredEntriesEveryMinute_UntilDisposed()
    {
        var clock = new ManualClock();
        var codes = new OutstandingAuthorizationCodes(clock);
        ManualTimer sweep = Assert.Single(clock.Timers);
        Assert.Equal(TimeSpan.FromMinutes(1), sweep.DueTime);
        Assert.Equal(TimeSpan.FromMinutes(1), sweep.Period);

        Assert.True(codes.TryAdd("abandoned", clock.GetUtcNow().AddSeconds(30)));
        Assert.True(codes.TryAdd("active", clock.GetUtcNow().AddMinutes(5)));
        clock.Advance(TimeSpan.FromMinutes(1));
        sweep.Fire();

        // An entry can be added again only once it is gone, so this shows which one the sweep removed.
        Assert.True(codes.TryAdd("abandoned", clock.GetUtcNow().AddMinutes(5)));
        Assert.False(codes.TryAdd("active", clock.GetUtcNow().AddMinutes(5)));

        codes.Dispose();
        Assert.True(sweep.Disposed);
    }

    /// <summary>A clock that moves, and timers that fire, only when a test says so.</summary>
    private sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset _now = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

        internal List<ManualTimer> Timers { get; } = [];

        public override DateTimeOffset GetUtcNow() => _now;

        internal void Advance(TimeSpan by) => _now += by;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ManualTimer(callback, state, dueTime, period);
            Timers.Add(timer);
            return timer;
        }
    }

    private sealed class ManualTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) : ITimer
    {
        internal TimeSpan DueTime { get; } = dueTime;

        internal TimeSpan Period { get; } = period;

        internal bool Disposed { get; private set; }

        internal void Fire() => callback(state);

        public bool Change(TimeSpan newDueTime, TimeSpan newPeriod) => false;

        public void Dispose() => Disposed = true;

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }
}
