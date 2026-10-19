


pragma circom 2.2.3;
// Circuit checks multiplication

template Multiplier() {

    // Declaration of Signals
    signal input a;
    signal input b;
    signal output c;

    // Constraints
    a * b ==> c;
}


component main = Multiplier();