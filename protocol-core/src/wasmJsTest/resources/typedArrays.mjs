export function newUint8Array(length) {
    return new Uint8Array(length);
}

export function uint8ArrayValue(array, index) {
    return array[index];
}

export function setUint8ArrayValue(array, index, value) {
    array[index] = value;
}
