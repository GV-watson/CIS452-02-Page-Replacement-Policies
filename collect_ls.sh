
for n in 20 40 60 80 100 120 140 160 180 200
do
    echo ""
    echo "========== ALLOCATION: $n =========="

    for p in fifo lru clock lfu
    do
        echo -n "$p: "

        ./vmtrace -p "$p" -n "$n" -q ls -l -a \
            | grep "^Page Allocation:"
    done
done

