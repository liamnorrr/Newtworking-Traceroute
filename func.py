import numpy as np

A = np.array([
    [2, -5],
    [1/2, -7/6]
])

det_A = np.linalg.det(A)
eigen_val_A = np.linalg.eigvals(A)
print(det_A, eigen_val_A)

