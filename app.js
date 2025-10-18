const express = require('express')
const {open} = require('sqlite')
const sqlite3 = require('sqlite3')
const path = require('path')
const bcrypt = require('bcrypt')

const dataBasePath = path.join(__dirname, 'userData.db')

const app = express()
app.use(express.json())

let db = null

const initializeDbAndServer = async () => {
  try {
    db = await open({
      filename: dataBasePath,
      driver: sqlite3.Database,
    })
    app.listen(3000, () =>
      console.log('Server Running at http://localhost:3000/'),
    )
  } catch (error) {
    console.error(`DB Error: ${error.message}`)
    process.exit(1)
  }
}
initializeDbAndServer()

const validatePassword = password => {
  return password.length > 4
}

app.post('/register', async (request, response) => {
  const {username, name, password, gender, location} = request.body

  if (!validatePassword(password)) {
    response.status(400).send('Password is too short')
    return
  }

  try {
    const hashedPassword = await bcrypt.hash(password, 10)
    const selectUserQuery = `SELECT * FROM user WHERE username = ?`
    const dbUser = await db.get(selectUserQuery, [username])

    if (dbUser === undefined) {
      const createUserQuery = `INSERT INTO user (username, name, password, gender, location)
                VALUES (?, ?, ?, ?, ?)`
      await db.run(createUserQuery, [
        username,
        name,
        hashedPassword,
        gender,
        location,
      ])
      response.send('User created successfully')
    } else {
      response.status(400).send('User already exists')
    }
  } catch (error) {
    console.error(`Error in /register: ${error.message}`)
    response.status(500).send('Internal Server Error')
  }
})

app.post('/login', async (request, response) => {
  const {username, password} = request.body

  try {
    const selectUserQuery = `SELECT * FROM user WHERE username = ?`
    const dbUser = await db.get(selectUserQuery, [username])

    if (dbUser === undefined) {
      response.status(400).send('Invalid user')
    } else {
      const isPasswordMatched = await bcrypt.compare(password, dbUser.password)

      if (isPasswordMatched) {
        response.send('Login success!')
      } else {
        response.status(400).send('Invalid password')
      }
    }
  } catch (error) {
    console.error(`Error in /login: ${error.message}`)
    response.status(500).send('Internal Server Error')
  }
})

app.put('/change-password', async (request, response) => {
  const {username, oldPassword, newPassword} = request.body


    const selectUserQuery = `SELECT * FROM user WHERE username = ?`
    const dbUser = await db.get(selectUserQuery, [username])

    if (dbUser === undefined) {
      response.status(400).send('Invalid user')
    } else {
      const isPasswordMatched = await bcrypt.compare(
        oldPassword,
        dbUser.password,
      )

      if (isPasswordMatched === true) {
        if (validatePassword(newPassword)) {
              const hashedPassword = await bcrypt.hash(newPassword, 10)
              const updatePasswordQuery = `UPDATE user SET password = ? WHERE username = ?`
              await db.run(updatePasswordQuery, [hashedPassword, username])
              response.send('Password updated')
        }
        
       else {
        response.status(400).send('Password is too short')
      }
    }
    else {
        response.status(400).send('Invalid current password')
    }
    }
})

module.exports = app

    