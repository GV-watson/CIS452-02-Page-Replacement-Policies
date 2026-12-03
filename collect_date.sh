#!/bin/bash

# Collect VM page replacement statistics for date -u

for n in 20 40 60 80 100 120 140 160
do
    echo ""
    echo "========== ALLOCATION: $n =========="

    for policy in fifo lru clock lfu
    do
        echo -n "$policy: "

        ./vmtrace -p "$policy" -n "$n" -q date -u \
            | grep "^Page Allocation:"
    done
done
