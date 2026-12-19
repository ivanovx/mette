export function newUint8Array(length) {
    return new Uint8Array(length);
}

export function uint8ArrayValue(array, index) {
    return array[index];
}

export function setUint8ArrayValue(array, index, value) {
    array[index] = value;
}

// Little-endian 32-bit access: one Wasm/JS boundary crossing per four bytes.
export function uint8ArrayWord(array, offset) {
    return array[offset] | (array[offset + 1] << 8) | (array[offset + 2] << 16) | (array[offset + 3] << 24);
}

export function setUint8ArrayWord(array, offset, word) {
    array[offset] = word;
    array[offset + 1] = word >> 8;
    array[offset + 2] = word >> 16;
    array[offset + 3] = word >> 24;
}

export function zeroUint8Array(array) {
    array.fill(0);
}
