// This circuit simply proves the "hidden number" is big enough without actually revealing the number

// When we look at the problem at hand, the main idea comes down to "Is this number > 70?"
// But to verify this, the device would actually have to send the actual number over.
// This is an information leak and breach on the trust level.

// This threshold circuit will prevent this


pragma circom 2.2.3;

// Checking circomlib's comparator components
include "circomlib/circuits/comparators.circom";

// To Prove: 'my secret number/score >= threshold' WITHOUT revealing the score

template Threshold() {

    // --- private input: this is the real score, never revealed
    signal input score;

    // --- public input: threshold that is available to everyone

    signal input threshold;

    // GreaterEqThan(n) --> compares two numbers that each fit in n bits
    // 32 bits handle more than enough values for us

    component gte = GreaterEqThan(32);

    // feeding the values into the signals

    gte.in[0] <== score;
    gte.in[1] <== threshold;

    // gte.out is an output of the component. It calculates it based on the input
    // gte.out is 1 if score is >= threshold, else its 0
    // it is forced to be 1 so a proof only generates when the score ACTUALLY meets the threshold

    gte.out === 1;
}

component main {public [threshold]} = Threshold();

