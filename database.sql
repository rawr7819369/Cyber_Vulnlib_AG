DROP DATABASE IF EXISTS vulnlib;
CREATE DATABASE vulnlib;
USE vulnlib;

-- Users table
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(100) NOT NULL UNIQUE,
  email VARCHAR(150) NOT NULL UNIQUE,
  password VARCHAR(255) NOT NULL,
  role ENUM('user', 'admin') DEFAULT 'user',
  bio TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Books table
CREATE TABLE IF NOT EXISTS books (
  id INT AUTO_INCREMENT PRIMARY KEY,
  title VARCHAR(200) NOT NULL,
  author VARCHAR(150) NOT NULL,
  description TEXT,
  available BOOLEAN DEFAULT TRUE
);

-- Loans table
CREATE TABLE IF NOT EXISTS loans (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  book_id INT NOT NULL,
  borrowed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  returned_at TIMESTAMP NULL,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (book_id) REFERENCES books(id)
);

-- Reviews table
CREATE TABLE IF NOT EXISTS reviews (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  book_id INT NOT NULL,
  rating INT CHECK (rating BETWEEN 1 AND 5),
  content TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (book_id) REFERENCES books(id)
);

-- Seed users
-- Passwords are bcrypt hashes of "password123"
INSERT INTO users (username, email, password, role, bio) VALUES
('admin', 'admin@vulnlib.com', '$2a$10$WTj2shy17leO4JJCbQmKE.3vpLE3lNNp2loAN2tDoGURrAdfi1aaG', 'admin', 'Library administrator with full system access.'),
('alice', 'alice@email.com', '$2a$10$WTj2shy17leO4JJCbQmKE.3vpLE3lNNp2loAN2tDoGURrAdfi1aaG', 'user', 'Book lover and regular borrower.'),
('bob', 'bob@email.com', '$2a$10$WTj2shy17leO4JJCbQmKE.3vpLE3lNNp2loAN2tDoGURrAdfi1aaG', 'user', 'I read mostly mystery novels.'),
('carol', 'carol@email.com', '$2a$10$WTj2shy17leO4JJCbQmKE.3vpLE3lNNp2loAN2tDoGURrAdfi1aaG', 'user', 'Science fiction enthusiast.');

-- Seed books
INSERT INTO books (title, author, description) VALUES
('The Great Gatsby', 'F. Scott Fitzgerald', 'A story of wealth, love, and the American Dream in the 1920s.'),
('To Kill a Mockingbird', 'Harper Lee', 'A powerful story of racial injustice and childhood innocence.'),
('1984', 'George Orwell', 'A dystopian novel about a totalitarian society and surveillance.'),
('Dune', 'Frank Herbert', 'An epic science fiction saga set on a desert planet.'),
('The Hobbit', 'J.R.R. Tolkien', 'A hobbit embarks on an unexpected adventure with dwarves and a wizard.');

-- Seed loans
INSERT INTO loans (user_id, book_id, borrowed_at) VALUES
(2, 1, NOW()),
(2, 3, NOW()),
(3, 2, NOW()),
(4, 4, NOW());

-- Seed reviews
INSERT INTO reviews (user_id, book_id, rating, content) VALUES
(2, 1, 5, 'Absolutely loved this book. A timeless classic.'),
(3, 2, 4, 'Very moving story. Highly recommend.'),
(4, 4, 5, 'Best sci-fi book I have ever read.');
