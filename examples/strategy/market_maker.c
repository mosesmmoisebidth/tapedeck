// tapedeck demo: a toy market maker with a bug that only shows up in production.
//
// It reads a tape of quotes (time, bid, ask), keeps a smoothed fair value, and
// quotes a buy order just under it. A risk check stops everything if an order
// is ever priced far from the market.
//
// One line of the tape is damaged: its ask price is missing. The parser below
// accepts the line anyway (it asks sscanf for "at least 2" fields instead of
// exactly 3), the ask is taken as 0, the fair value is dragged down, and a few
// lines later the risk check fires. The crash happens far from the cause.
//
// With tapedeck: record it once, open it in tapedeck studio, and use "who
// wrote it?" on order_price, then fair, then last_ask, to walk from the crash
// back to the damaged line.
#include <stdio.h>
#include <stdlib.h>
#include <x86intrin.h>

double last_bid = 0;     // the latest quote
double last_ask = 0;
double fair = 0;         // smoothed mid price
double order_price = 0;  // the order we are about to send
int order_qty = 0;
long orders_sent = 0;

static void on_quote(double bid, double ask) {
  last_bid = bid;
  last_ask = ask;
  double mid = (last_bid + last_ask) / 2.0;
  fair = fair == 0 ? mid : 0.8 * fair + 0.2 * mid;
}

static void quote_order(void) {
  order_price = fair - 0.05;  // buy just under fair value
  order_qty = 100;
}

static void risk_check(void) {
  double market = last_bid;
  if (order_price < market * 0.97 || order_price > market * 1.03) {
    fprintf(stderr, "RISK: order price %.2f is far from the market (%.2f), stopping\n", order_price, market);
    abort();
  }
}

int main(int argc, char** argv) {
  const char* path = argc > 1 ? argv[1] : "tape.csv";
  FILE* tape = fopen(path, "r");
  if (!tape) {
    perror(path);
    return 1;
  }
  setvbuf(stdout, NULL, _IONBF, 0);
  char line[128];
  unsigned long long slowest = 0;
  while (fgets(line, sizeof line, tape)) {
    unsigned long long t0 = __rdtsc();  // tick-to-order latency, in CPU cycles
    char when[16];
    double bid = 0, ask = 0;
    if (sscanf(line, "%15[^,],%lf,%lf", when, &bid, &ask) < 2) continue;  // BUG: should be != 3
    on_quote(bid, ask);
    quote_order();
    risk_check();
    orders_sent++;
    printf("%s  bid %.2f  ask %.2f  ->  buy %d @ %.2f\n", when, bid, ask, order_qty, order_price);
    unsigned long long cycles = __rdtsc() - t0;
    if (cycles > slowest) slowest = cycles;
  }
  printf("done: %ld orders, slowest tick %llu cycles\n", orders_sent, slowest);
  return 0;
}
