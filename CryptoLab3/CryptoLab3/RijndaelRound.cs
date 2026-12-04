using CryptoLab1.Core;

namespace CryptoLab3;

internal sealed class RijndaelRound : IRoundFunction
{
    private readonly BinaryPolynomialService field = new();
    private readonly byte modulus;
    private readonly Lazy<byte[]> forward;
    private readonly Lazy<byte[]> inverse;
    private static readonly byte[] Mix = [2, 3, 1, 1];
    private static readonly byte[] InverseMix = [14, 11, 13, 9];

    public RijndaelRound(byte modulus)
    {
        field.ValidateModulus(modulus);
        this.modulus = modulus;
        forward = new Lazy<byte[]>(() => BuildTable(false));
        inverse = new Lazy<byte[]>(() => BuildTable(true));
    }

    public byte Multiply(byte a, byte b) => BinaryPolynomialService.MultiplyReduced(a, b, modulus);
    public byte Substitute(byte value) => forward.Value[value];

    private static byte Rotate(byte value, int bits) => (byte)((value << bits) | (value >> (8 - bits)));

    private byte Reciprocal(byte value) => value == 0 ? (byte)0 : field.Inverse(value, modulus);

    private byte[] BuildTable(bool reverse)
    {
        var table = new byte[256];
        for (int i = 0; i < table.Length; i++)
        {
            byte a = (byte)i;
            if (reverse)
                table[i] = Reciprocal((byte)(Rotate(a, 1) ^ Rotate(a, 3) ^ Rotate(a, 6) ^ 0x05));
            else
            {
                a = Reciprocal(a);
                table[i] = (byte)(a ^ Rotate(a, 1) ^ Rotate(a, 2) ^ Rotate(a, 3) ^ Rotate(a, 4) ^ 0x63);
            }
        }
        return table;
    }

    public byte[] Transform(byte[] inputBlock, byte[] roundKey)
    {
        var state = (byte[])inputBlock.Clone();
        Encrypt(state, roundKey, false);
        return state;
    }

    public void Encrypt(Span<byte> state, byte[] key, bool last)
    {
        ShiftAndSubstitute(state, false);
        if (!last) MixColumns(state, Mix);
        AddKey(state, key);
    }

    public void Decrypt(Span<byte> state, byte[] key, bool last)
    {
        ShiftAndSubstitute(state, true);
        AddKey(state, key);
        if (!last) MixColumns(state, InverseMix);
    }

    public static void AddKey(Span<byte> state, byte[] key)
    {
        for (int i = 0; i < state.Length; i++)
            state[i] ^= key[i];
    }

    private void ShiftAndSubstitute(Span<byte> state, bool reverse)
    {
        int columns = state.Length / 4;
        Span<byte> source = stackalloc byte[state.Length];
        state.CopyTo(source);
        var table = reverse ? inverse.Value : forward.Value;
        for (int row = 0; row < 4; row++)
        {
            int offset = row;
            if (columns == 8 && row >= 2) offset++;
            if (reverse) offset = columns - offset;
            for (int col = 0; col < columns; col++)
                state[4 * col + row] = table[source[4 * ((col + offset) % columns) + row]];
        }
    }

    private void MixColumns(Span<byte> state, byte[] coefficients)
    {
        Span<byte> column = stackalloc byte[4];
        for (int start = 0; start < state.Length; start += 4)
        {
            state.Slice(start, 4).CopyTo(column);
            for (int row = 0; row < 4; row++)
            {
                byte value = 0;
                for (int i = 0; i < 4; i++)
                    value ^= Multiply(column[(row + i) % 4], coefficients[i]);
                state[start + row] = value;
            }
        }
    }
}
