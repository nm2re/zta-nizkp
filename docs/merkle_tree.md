# What is a Merkle Tree?

It is just a way to squash a big list of values down to a single number which we will be calling the "root"

                 ROOT                <- one number, fingerprint of everything
              /        \
          hash           hash
         /    \         /    \
      hash    hash   hash    hash
      / \     / \    / \     / \
    10  25  40 55  70 85  100 115    <- the actual list (the "leaves")

- Here the bottom row will have my real values -> `leaves`
- Each row up we will create the hashes of those two values -> `parent`
- And again so forth -> `grandparent`

This is useful because of a few reasons:

- Say the list has a million entries. To prove “value X is in this list,” you don’t need to send the whole million. You just need the handful of values along the path from X up to the root (one “sibling” at each level). The other person re-hashes up using those, and if they land on the known root, X is genuinely in the list. For a million entries that’s only ~20 values instead of a million.

## Banned List of Credentials on Merkle Tree

List of all the credentials which are banned will be on the merkle tree

To Prove if you are NOT on the list we need the gap argument

- Assuming the list is: [10,25,40,55,70,85]
- Your Credential is 50 and it is not on the list

To prove this, we just need to show

- Entry 40 is in the list
- Entry 55 is in the list
- 40 is adjacent to 55.
- Since 40 < 50 < 55 and 50 is in between them, 50 cannot be on the list

