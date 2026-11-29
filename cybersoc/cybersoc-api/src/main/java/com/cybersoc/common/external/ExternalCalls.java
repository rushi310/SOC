package com.cybersoc.common.external;

import io.micrometer.core.instrument.MeterRegistry;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Every call to something outside (connectors, health checks, enrichment providers) goes through here: never inside a
 * database transaction (a slow target must not hold a connection, a rollback must not erase what happened), always with a
 * time limit, and with a limited number of calls per target.
 */
@Component
public class ExternalCalls {

    private static final Logger log = LoggerFactory.getLogger(ExternalCalls.class);
    private static final int MAX_PARALLEL_PER_TARGET = 4;

    /** What became of a call. Only {@link #ANSWERED} says anything about the target. */
    public enum Status {
        ANSWERED,
        /** Certainly not started. */
        NOT_STARTED,
        /** No answer in time; it may still be running. */
        TIMED_OUT,
        /** The client code failed; whether the target did something is not known. */
        FAILED
    }

    public record Result<T>(Status status, T value, String problem) {
        public boolean answered() {
            return status == Status.ANSWERED;
        }
    }

    private final MeterRegistry metrics;
    private final Map<Object, Semaphore> limits = new ConcurrentHashMap<>();

    public ExternalCalls(MeterRegistry metrics) {
        this.metrics = metrics;
    }

    /**
     * @param kind   for metrics and logs: a fixed word such as "action"
     * @param target calls to the same target share a limit
     */
    public <T> Result<T> call(String kind, Object target, Duration timeout, Callable<T> code) {
        requireNoTransaction();
        long started = System.nanoTime();
        Result<T> result = run(kind, target, timeout, code);
        metrics.timer("cybersoc.external.calls", "kind", kind, "outcome", result.status().name())
                .record(Duration.ofNanos(System.nanoTime() - started));
        return result;
    }

    private <T> Result<T> run(String kind, Object target, Duration timeout, Callable<T> code) {
        long deadline = System.nanoTime() + Math.max(1, timeout.toNanos());
        Semaphore limit = limits.computeIfAbsent(target, t -> new Semaphore(MAX_PARALLEL_PER_TARGET));
        try {
            if (!limit.tryAcquire(timeout.toNanos() / 2, TimeUnit.NANOSECONDS)) {
                return new Result<>(Status.NOT_STARTED, null, "too many calls to this target are running");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result<>(Status.NOT_STARTED, null, "the server is stopping");
        }
        FutureTask<T> task = new FutureTask<>(code);
        Thread.ofVirtual().name(kind + "-", 0).start(() -> {
            try {
                task.run();
            } finally {
                limit.release(); // when the call is really over, also if nobody waits any more
            }
        });
        try {
            return new Result<>(Status.ANSWERED, task.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS), null);
        } catch (TimeoutException e) {
            task.cancel(true);
            return new Result<>(Status.TIMED_OUT, null, "no answer in time");
        } catch (ExecutionException e) {
            log.warn("External {} call failed unexpectedly", kind, e.getCause());
            return new Result<>(Status.FAILED, null, "failed unexpectedly (" + e.getCause().getClass().getSimpleName() + ")");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result<>(Status.TIMED_OUT, null, "the server stopped while waiting");
        }
    }

    public static void requireNoTransaction() {
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new IllegalStateException("External systems must not be called inside a database transaction");
        }
    }
}
