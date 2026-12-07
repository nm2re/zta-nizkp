"""
File will contain all Classes that Verifier will need in its main.py
"""

from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, StringConstraints


# a resource name: lowercase words joined by hyphens, bounded length
ResourceName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z-]{0,31}$")]
# A field element: decimal digits only, bounded length (BN254 values are ~77 digits)
FieldElement = Annotated[str, StringConstraints(pattern=r"^\d{1,80}$")]


class Proof(BaseModel):
    """
    A Groth16 proof exactly how snarkJS would produce it
    """

    model_config = ConfigDict(extra="forbid")
    pi_a: list[FieldElement] = Field(min_length=2, max_length=3)
    pi_b: list[Annotated[list[FieldElement], Field(min_length=1, max_length=2)]] = Field(min_length=3, max_length=3)
    pi_c: list[FieldElement] = Field(min_length=2, max_length=3)
    protocol: Literal["groth16"]
    curve: Literal["bn128"]


class ProofBundle(BaseModel):
    """
    One proof plus its public signals
    """
    model_config = ConfigDict(extra="forbid")
    proof: Proof
    public_signals: list[FieldElement] = Field(min_length=0, max_length=8)


class VerifyRequest(BaseModel):
    """
    The full request: authentication proof and revocation proof
    """
    model_config = ConfigDict(extra="forbid")
    resource: ResourceName
    auth: ProofBundle
    revocation: ProofBundle
