/*
 * Clean-room OpenMP Memory Bandwidth Microbenchmark written specifically for ServerFAT.
 * Original implementation (not derived from upstream McCalpin stream.c) evaluating
 * four vector kernels: Copy, Scale, Add, and Triad.
 * Usage: stream [-n array_elements] [-t iterations]
 */
#define _POSIX_C_SOURCE 200809L
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _OPENMP
#include <omp.h>
#endif

static double wall_time(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    /* Default ~64 MiB per array (8M doubles) to exceed typical LLC sizes */
    size_t n = 8388608ULL;
    int ntimes = 10;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
            n = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) {
            ntimes = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [-n elements] [-t iterations]\n", argv[0]);
            return 0;
        }
    }
    if (n < 1024) n = 1024;
    if (ntimes < 2) ntimes = 2;

    double *a = aligned_alloc(64, ((n * sizeof(double) + 63) / 64) * 64);
    double *b = aligned_alloc(64, ((n * sizeof(double) + 63) / 64) * 64);
    double *c = aligned_alloc(64, ((n * sizeof(double) + 63) / 64) * 64);
    if (!a || !b || !c) {
        fprintf(stderr, "Allocation failed for %zu elements\n", n);
        free(a); free(b); free(c);
        return 1;
    }

    int openmp_enabled = 0;
    int threads = 1;
#ifdef _OPENMP
    openmp_enabled = 1;
    #pragma omp parallel
    {
        #pragma omp master
        threads = omp_get_num_threads();
    }
#endif

    /* First-touch parallel initialization for NUMA locality */
#ifdef _OPENMP
    #pragma omp parallel for schedule(static)
#endif
    for (size_t i = 0; i < n; i++) {
        a[i] = 1.0;
        b[i] = 2.0;
        c[i] = 0.0;
    }

    const double scalar = 3.0;
    double mintime[4] = {DBL_MAX, DBL_MAX, DBL_MAX, DBL_MAX};
    double maxtime[4] = {0.0, 0.0, 0.0, 0.0};
    double avgtime[4] = {0.0, 0.0, 0.0, 0.0};
    const char *label[4] = {"Copy:", "Scale:", "Add:", "Triad:"};
    const double bytes[4] = {
        2.0 * sizeof(double) * (double)n,
        2.0 * sizeof(double) * (double)n,
        3.0 * sizeof(double) * (double)n,
        3.0 * sizeof(double) * (double)n,
    };

    for (int k = 0; k < ntimes; k++) {
        double t0 = wall_time();
#ifdef _OPENMP
        #pragma omp parallel for schedule(static)
#endif
        for (size_t i = 0; i < n; i++) c[i] = a[i];
        double dt0 = wall_time() - t0;

        double t1 = wall_time();
#ifdef _OPENMP
        #pragma omp parallel for schedule(static)
#endif
        for (size_t i = 0; i < n; i++) b[i] = scalar * c[i];
        double dt1 = wall_time() - t1;

        double t2 = wall_time();
#ifdef _OPENMP
        #pragma omp parallel for schedule(static)
#endif
        for (size_t i = 0; i < n; i++) c[i] = a[i] + b[i];
        double dt2 = wall_time() - t2;

        double t3 = wall_time();
#ifdef _OPENMP
        #pragma omp parallel for schedule(static)
#endif
        for (size_t i = 0; i < n; i++) a[i] = b[i] + scalar * c[i];
        double dt3 = wall_time() - t3;

        double times[4] = {dt0, dt1, dt2, dt3};
        if (k > 0) {
            for (int j = 0; j < 4; j++) {
                avgtime[j] += times[j];
                if (times[j] < mintime[j]) mintime[j] = times[j];
                if (times[j] > maxtime[j]) maxtime[j] = times[j];
            }
        }
    }

    printf("ServerFAT STREAM benchmark\n");
    printf("Array size = %llu (elements), Offset = 0 (elements)\n", (unsigned long long)n);
    printf("Memory per array = %.1f MiB\n", (double)n * sizeof(double) / (1024.0 * 1024.0));
    printf("Total memory required = %.1f MiB\n", 3.0 * (double)n * sizeof(double) / (1024.0 * 1024.0));
    printf("Each kernel executed %d times.\n", ntimes);
    printf("Number of Threads requested = %d\n", threads);
    printf("OpenMP enabled = %s\n", openmp_enabled ? "yes" : "no");
    printf("Function    Best Rate MB/s  Avg time     Min time     Max time\n");
    for (int j = 0; j < 4; j++) {
        double avg = avgtime[j] / (double)(ntimes - 1);
        double rate_mb = (mintime[j] > 0.0) ? (1.0e-6 * bytes[j] / mintime[j]) : 0.0;
        printf("%-11s %12.1f  %11.6f  %11.6f  %11.6f\n",
               label[j], rate_mb, avg, mintime[j], maxtime[j]);
    }

    /* Full-array validation across all elements after ntimes iterations */
    double aj = 1.0, bj = 2.0, cj = 0.0;
    for (int k = 0; k < ntimes; k++) {
        cj = aj;
        bj = scalar * cj;
        cj = aj + bj;
        aj = bj + scalar * cj;
    }
    double max_err = 0.0;
#ifdef _OPENMP
    #pragma omp parallel for reduction(max:max_err) schedule(static)
#endif
    for (size_t i = 0; i < n; i++) {
        double e = fabs(a[i] - aj) + fabs(b[i] - bj) + fabs(c[i] - cj);
        if (e > max_err) max_err = e;
    }
    double scale = fabs(aj) > 1.0 ? fabs(aj) : 1.0;
    int rc = 0;
    if (max_err > 1e-6 * scale) {
        fprintf(stderr, "Solution Validates: FAILED (max_err=%.6g)\n", max_err);
        rc = 2;
    } else {
        printf("Solution Validates: max error %.6g across %zu elements\n", max_err, n);
    }

    free(a);
    free(b);
    free(c);
    return rc;
}

