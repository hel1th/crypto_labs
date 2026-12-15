using System.Diagnostics;
using System.Numerics;
using CryptoLab1.Core;
using CryptoLab1.Des;
using CryptoLab3;
using CryptoLab4;

if (args is ["bob", var algorithm])
{
    Receive(algorithm);
    return;
}

if (args is [var input])
{
    Console.WriteLine(string.Join(" ", PrimitiveRoots.FindAll(int.Parse(input))));
    return;
}

long total = 0;
for (int n = 2; n <= 100_000; n++)
{
    var roots = PrimitiveRoots.FindAll(n);
    if (n <= 20)
        Console.WriteLine($"n = {n,2} | {string.Join(" ", roots)}");
    total += roots.Count();
}
Console.WriteLine($"Всего корней для 2 ≤ n ≤ 100000: {total}");

Send("DES");
Send("Rijndael");

static ISymmetricCipher CreateCipher(string algorithm) =>
    algorithm == "DES" ? DesCipherFactory.Create() : new RijndaelCipher(16);

static void Send(string algorithm)
{
    var start = new ProcessStartInfo(Environment.ProcessPath!)
    {
        UseShellExecute = false,
        RedirectStandardInput = true,
        RedirectStandardOutput = true
    };
    if (Path.GetFileNameWithoutExtension(start.FileName) == "dotnet")
        start.ArgumentList.Add(typeof(Program).Assembly.Location);
    start.ArgumentList.Add("bob");
    start.ArgumentList.Add(algorithm);
    using var bob = Process.Start(start)!;

    var alice = new DiffieHellman();
    bob.StandardInput.WriteLine(alice.PublicKey);
    var publicKey = BigInteger.Parse(bob.StandardOutput.ReadLine()!);
    var cipher = CreateCipher(algorithm);
    cipher.SetKey(alice.GetKey(publicKey, cipher.BlockSizeBytes));

    var block = new byte[cipher.BlockSizeBytes];
    Random.Shared.NextBytes(block);
    bob.StandardInput.WriteLine(Convert.ToHexString(cipher.Encrypt(block)));
    bob.StandardInput.Close();
    string? restored = bob.StandardOutput.ReadLine();
    bob.WaitForExit();
    if (bob.ExitCode != 0 || restored != Convert.ToHexString(block))
        throw new InvalidOperationException("Ошибка расшифрования блока.");
    Console.WriteLine($"{algorithm}, процессы {Environment.ProcessId} и {bob.Id}: блок совпал.");
}

static void Receive(string algorithm)
{
    var bob = new DiffieHellman();
    var publicKey = BigInteger.Parse(Console.ReadLine()!);
    Console.WriteLine(bob.PublicKey);
    var cipher = CreateCipher(algorithm);
    cipher.SetKey(bob.GetKey(publicKey, cipher.BlockSizeBytes));
    var encrypted = Convert.FromHexString(Console.ReadLine()!);
    Console.WriteLine(Convert.ToHexString(cipher.Decrypt(encrypted)));
}
