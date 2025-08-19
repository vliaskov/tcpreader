How to compile:
gcc -o tcp-reader tcp-reader.c -lssl -lcrypto

How to run:
 1. Reproduce the infinite loop:
    for c in $(seq 1 30); do for a in $(seq 1 2); do ./tcp-reader-background.sh; done; sleep 0.2; echo "Killing...";  killall tcp-reader; done;
 2. Reproduce the slowdown:
     in $(seq 1 200); do ./tcp-reader-background.sh; done;
