using System.Numerics;

namespace CryptoLab2.Primality;

public interface IPrimalityTest
{
    PrimalityTestResult Check(BigInteger candidate, double minimumProbability);
}

public sealed record PrimalityTestResult(
    bool IsProbablyPrime,
    int Iterations,
    double RequestedConfidence,
    double? CompositeAcceptanceUpperBound,
    BigInteger? Witness);
