using System.Text;
using System.Numerics;
using CryptoLab2.NumberTheory;
using CryptoLab2.Numerics;
using CryptoLab2.Primality;
using CryptoLab2.Randomness;
using CryptoLab2.Rsa;
using CryptoLab2.Cryptanalysis;
Console.OutputEncoding = Encoding.UTF8;
var numbers = new NumberTheoryService();

BigInteger a = 240, b = 46;
void Show(string input, object result, string equality, bool correct) =>
    Console.WriteLine($"{input} = {result}; проверка {equality}: {correct}");

var gcd = numbers.Gcd(a, b);
Show($"Gcd({a}, {b})", gcd, "g=2", gcd == 2);
var binary = numbers.BinaryGcd(a, b);
Show($"BinaryGcd({a}, {b})", binary, "g=2", binary == 2);
var bezout = numbers.ExtendedGcd(a, b);
Show($"ExtendedGcd({a}, {b})", bezout, "ax+by=g", a * bezout.X + b * bezout.Y == bezout.Gcd);
var lcm = numbers.Lcm(a, b);
Show($"Lcm({a}, {b})", lcm, "gcd*lcm=|a*b|", gcd * lcm == BigInteger.Abs(a * b));
Console.WriteLine("");
var inverse = numbers.ModInverse(7, 26);
Show("ModInverse(7, 26)", inverse, "7*inverse mod 26=1", 7 * inverse % 26 == 1);
var power = numbers.ModPow(4, 13, 497);
Show("ModPow(4, 13, 497)", power, "result=445", power == 445);
Console.WriteLine("");
var legendre = numbers.LegendreSymbol(2, 7);
Show("LegendreSymbol(2, 7)", legendre, "3^2 mod 7=2, символ=1", 3 * 3 % 7 == 2 && legendre == 1);
var jacobi = numbers.JacobiSymbol(2, 15);
Show("JacobiSymbol(2, 15)", jacobi, "(-1)*(-1)=1", jacobi == 1);
BigInteger n = 360;
Console.WriteLine("");
var factors = numbers.Factorize(n);
var product = BigInteger.One;
foreach (var factor in factors)
{
    product *= BigInteger.Pow(factor.Prime, factor.Exponent);
}
Show($"Factorize({n})", string.Join(" * ", factors.Select(f => $"{f.Prime}^{f.Exponent}")), "произведение=n", product == n);
var phi = numbers.TotientByDefinition(n);
Show($"TotientByDefinition({n})", phi, "ф=96", phi == 96);
phi = numbers.TotientByFactorization(n);
Show($"TotientByFactorization({n})", phi, "ф=96", phi == 96);
var fourier = numbers.TotientByFourier((int)n);
Show($"TotientByFourier({n})", fourier, "ф=96 с допуском 1e-8",
    fourier.NearestInteger == 96 && Math.Abs(fourier.Approximation - 96) <= 1e-8);
Console.WriteLine("");
var lambda = numbers.Carmichael(n);
Show($"Carmichael({n})", lambda, "НОК(2,6,4)=12", lambda == 12);
var cos = ElementaryRealMath.Cos(Math.PI / 3);
Show("Cos(pi/3)", cos, "cos=0.5 с допуском 1e-12", Math.Abs(cos - 0.5) <= 1e-12);

Console.WriteLine("");
var random = new SystemRandomSource();
IPrimalityTest[] primalityTests =
[
    new FermatTest(numbers, random),
    new SolovayStrassenTest(numbers, random),
    new MillerRabinTest(numbers, random)
];

foreach (var test in primalityTests)
{
    var primality = test.Check(97, 0.99);
    Console.WriteLine($"{test.GetType().Name}: n=97, вероятно простое={primality.IsProbablyPrime}, " +
        $"раундов={primality.Iterations}, граница ошибки={primality.CompositeAcceptanceUpperBound?.ToString() ?? "нет"}, " +
        $"свидетель={primality.Witness?.ToString() ?? "нет"}");
Console.WriteLine("");
}

Console.WriteLine("");
Console.WriteLine("Генерация RSA: после теста Ферма кандидаты проходят Миллера–Рабина.");
var rsa = new RsaService(RsaService.PrimalityTestKind.Fermat, 0.999999, 16,
    numbers, random, new RsaKeyGenerationPolicy(10, 10000));
var rsaKeys = rsa.RegenerateKeys();
var encrypted = rsa.EncryptRepresentative(65);
Show($"RSA(n={rsaKeys.PublicKey.Modulus}, e={rsaKeys.PublicKey.Exponent}, m=65)", encrypted,
    "расшифрованное число равно 65", rsa.DecryptRepresentative(encrypted) == 65);
var codec = new RsaBlockCodec(numbers);
var message = Encoding.UTF8.GetBytes("Хомяк не мой, ой!");
var container = codec.Encrypt(message, rsaKeys.PublicKey);
var restored = codec.Decrypt(container, rsaKeys.PrivateKey);
Console.WriteLine("");
Show("RSA ", Convert.ToHexString(container.Data), Encoding.UTF8.GetString(restored),
    message.SequenceEqual(restored));
rsa.RegenerateKeys();
var encryptedAgain = rsa.EncryptRepresentative(65);
Show("RSA после повторной генерации ключей", encryptedAgain,
    "расшифрованное число равно 65", rsa.DecryptRepresentative(encryptedAgain) == 65);
var temp = Directory.CreateTempSubdirectory("CryptoLab2-");
try
{
    var sample = Path.Combine(temp.FullName, "sample.bin");
    var cipherFile = Path.Combine(temp.FullName, "encrypted");
    var plainFile = Path.Combine(temp.FullName, "restored");
    await File.WriteAllBytesAsync(sample, [0, 65, 255, 0, 0]);
    foreach (var source in args.Length == 0 ? new[] { sample } : args)
    {
        await codec.EncryptFileAsync(source, cipherFile, rsaKeys.PublicKey);
        await codec.DecryptFileAsync(cipherFile, plainFile, rsaKeys.PrivateKey);
        await using var original = File.OpenRead(source);
        await using var restoredFile = File.OpenRead(plainFile);
        var left = new byte[65536];
        var right = new byte[left.Length];
        if (original.Length != restoredFile.Length)
            throw new InvalidDataException("Размеры файлов отличаются.");
        int count;
        while ((count = await original.ReadAsync(left)) > 0)
        {
            await restoredFile.ReadExactlyAsync(right.AsMemory(0, count));
            if (!left.AsSpan(0, count).SequenceEqual(right.AsSpan(0, count)))
                throw new InvalidDataException("Содержимое файлов отличается.");
        }
        Console.WriteLine($"RSA: {Path.GetFileName(source)} — совпал");
    }
}
finally
{
    temp.Delete(true);
}

var quotients = ContinuedFractions.Expand(43, 19);
Console.WriteLine($"43/19 = [{string.Join(", ", quotients)}]; " +
    string.Join(", ", ContinuedFractions.GetConvergents(quotients).Select(f => $"{f.Numerator}/{f.Denominator}")));
Console.WriteLine("\n=== Атака Винера ===");

var vulnerableGenerator = new VulnerableRsaKeyGenerator(numbers, random);

var pair = vulnerableGenerator.Generate(candidateBitLength: 256, maximumAttempts: 100);
var result = WienerAttackService.Attack(pair.PublicKey);

Console.WriteLine($"n = {pair.PublicKey.Modulus}");
Console.WriteLine($"e = {pair.PublicKey.Exponent}");
Console.WriteLine($"Успех: {result.Succeeded}");

if (result.Recovered is { } r)
{
    Console.WriteLine($"d найден   = {r.D}");
    Console.WriteLine($"d исходный = {pair.PrivateKey.Exponent}  совпадает: {r.D == pair.PrivateKey.Exponent}");
    Console.WriteLine($"ф найдено  = {r.Phi}");
    Console.WriteLine($"ф исходное = {pair.Phi}  совпадает: {r.Phi == pair.Phi}");
    Console.WriteLine($"p, q       = {r.P}, {r.Q}");
}

// Console.WriteLine($"Рассмотрено подходящих дробей: {result.TestedConvergents.Count}");
// foreach (var c in result.TestedConvergents)
//     Console.WriteLine($"  {c.Numerator}/{c.Denominator}");
