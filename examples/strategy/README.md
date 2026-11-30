# The market maker demo

`market_maker.c` reads a tape of quotes (`time,bid,ask`), keeps a smoothed fair value, quotes
a buy order 5 cents under it, and runs a risk check that stops everything if an order is ever
priced more than 3% away from the market. It also times every tick with `rdtsc`, like a real
trading loop.

Line 41 of `tape.csv` is damaged: `09:31:05.000,100.91,` has no ask price. The parser asks
`sscanf` for "at least 2" fields instead of exactly 3, so it accepts the line with `ask = 0`.
The mid price halves, the fair value drops, and the order goes out at 90.77 while the market
is at 100.91. The risk check aborts.

In a live debugger you would see the abort, then have to guess, add prints, and run it again.
With tapedeck you record it once and walk backwards from the crash:

| step | "who wrote it?" on | lands on | what you see |
|---|---|---|---|
| 1 | `order_price` | `order_price = fair - 0.05;` in `quote_order()` | the price came from `fair` |
| 2 | `fair` | `fair = ... 0.2 * mid;` in `on_quote()` | `mid` is half what it should be |
| 3 | `last_ask` | `last_ask = ask;` in `on_quote()` | `ask = 0`, called from the parser in `main()` |

Each step stops on the instruction that does the write, before it runs, and tells you the
value it is about to write.

The same walk works in gdb:

```
$ tapedeck gdb
(gdb) continue
RISK: order price 90.77 is far from the market (100.91), stopping
Program received signal SIGABRT, Aborted.
(gdb) watch -l last_ask
(gdb) reverse-continue
Hardware watchpoint 1: -location last_ask
Old value = 0
New value = 100.93000000000001
0x000055555555526d in on_quote (bid=100.91, ask=0) at market_maker.c:28
28	  last_ask = ask;
(gdb) bt
#0  0x000055555555526d in on_quote (bid=100.91, ask=0) at market_maker.c:28
#1  0x00005555555554f7 in main (argc=2, argv=0x7fffffffdcf8) at market_maker.c:61
```

Going backwards, gdb stops on the instruction that writes, so "Old value" is the value after
the write (0) and "New value" the one before it (100.93).

The replay is exact: the same `rdtsc` values, the same branch counts, the same crash, every
time, even after `tape.csv` is deleted.
